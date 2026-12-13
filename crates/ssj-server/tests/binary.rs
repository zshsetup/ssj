mod common;

use std::time::Duration;

use common::*;
use ssj_net::Identity;
use ssj_proto::bootstrap::{Program, format_pin};
use ssj_proto::{ClientFrame, Env, ExitStatus, Hello, WindowSize};
use tokio::time::timeout;

fn size() -> WindowSize {
    WindowSize::new(24, 80).unwrap()
}

#[tokio::test]
async fn bootstrap_prints_one_line_releases_the_pipe_and_leaves_a_working_daemon() {
    let runtime = runtime_dir();
    let client = Identity::generate();
    let launched = launch(
        &runtime,
        &client,
        free_range(),
        "read x; echo got:$x; exit 3",
    );

    // exactly one line, so that nothing else can be mistaken for it.
    assert_eq!(launched.stdout.iter().filter(|b| **b == b'\n').count(), 1);
    assert!(
        launched.closed_after < Duration::from_secs(5),
        "{:?}",
        launched.closed_after
    );

    // the parent is gone and its pipes are closed, yet the daemon serves the session.
    let (mut tx, mut rx, conn) = open(&client, &launched.connect).await.unwrap();
    send(
        &mut tx,
        ClientFrame::Hello(Hello::Start {
            size: size(),
            env: Env::default(),
            agent: false,
        }),
    )
    .await;
    send(&mut tx, ClientFrame::Input(b"binary\n".to_vec())).await;
    let (output, exit) = read_until(&mut rx, |_| false).await;

    assert!(output.contains("got:binary"), "{output}");
    assert_eq!(exit, Some(ExitStatus::Code(3)));

    // after the client confirms, the daemon ends and its port is closed.
    send(&mut tx, ClientFrame::Close).await;
    // the daemon says goodbye before it ends, so the client does not wait for an answer.
    let reason = timeout(Duration::from_secs(1), conn.closed())
        .await
        .expect("the daemon closes the connection before it ends");
    assert!(matches!(
        reason,
        quinn::ConnectionError::ApplicationClosed(_)
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!reachable(&client, &launched.connect).await);
}

#[tokio::test]
async fn the_daemon_starts_the_shell_from_the_start_line_before_a_client_connects() {
    run_from_the_start_line(
        Program::Shell,
        "echo early-marker; read x; echo got:$x; exit 3",
    )
    .await;
}

// the start line, which the client writes once `ssh -G` has answered, takes the place of the
// arguments that the login was started with: here the `RemoteCommand` of a config.
#[tokio::test]
async fn the_command_of_the_start_line_runs_in_place_of_the_arguments_of_the_server() {
    let command = "echo early-marker; read x; echo got:$x; exit 3";
    run_from_the_start_line(Program::Command(command.to_owned()), "echo wrong; exit 9").await;
}

async fn run_from_the_start_line(program: Program, script: &str) {
    use ssj_proto::bootstrap::{Launch, Prestart, format_start};
    let runtime = runtime_dir();
    let client = Identity::generate();
    let start = format_start(&Prestart {
        size: size(),
        env: Env::default(),
        agent: false,
        launch: Launch {
            program,
            terminal: true,
            compress: false,
        },
    })
    .unwrap();
    let stdin = format!("{}{start}", format_pin(&client.fingerprint()));
    let (status, stdout, stderr, _) = run_bootstrap(&runtime, &stdin, free_range(), script);
    assert!(status.success(), "{}", String::from_utf8_lossy(&stderr));
    let connect = ssj_proto::bootstrap::parse_connect(&stdout)
        .unwrap()
        .expect("a CONNECT line");

    // the shell has printed before anybody connects.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut tx, mut rx, _conn) = open(&client, &connect).await.unwrap();
    send(
        &mut tx,
        ClientFrame::Hello(Hello::Start {
            size: size(),
            env: Env::default(),
            agent: false,
        }),
    )
    .await;
    send(&mut tx, ClientFrame::Input(b"x\n".to_vec())).await;
    let (output, exit) = read_until(&mut rx, |_| false).await;
    assert!(output.contains("early-marker"), "{output}");
    assert!(output.contains("got:x"), "{output}");
    assert_eq!(exit, Some(ExitStatus::Code(3)));
}

#[test]
fn a_broken_start_line_is_ignored_and_the_hello_starts_the_shell() {
    let runtime = runtime_dir();
    let client = Identity::generate();
    let stdin = format!("{}SSJ START nonsense\n", format_pin(&client.fingerprint()));
    let (status, stdout, stderr, _) = run_bootstrap(&runtime, &stdin, free_range(), "cat");
    assert!(status.success(), "{}", String::from_utf8_lossy(&stderr));
    assert!(
        ssj_proto::bootstrap::parse_connect(&stdout)
            .unwrap()
            .is_some()
    );
}

/// The daemon shows its session id in its arguments, so that `ps` finds it by the id that the
/// client prints in its log.
#[cfg(not(target_env = "musl"))]
#[test]
fn the_daemon_shows_the_session_id_in_ps_until_it_ends() {
    let runtime = runtime_dir();
    let client = Identity::generate();
    let launched = launch(&runtime, &client, free_range(), "exit 0");
    let id = launched.connect.id.as_str().to_owned();
    let listed = || {
        let out = std::process::Command::new("ps")
            .args(["-A", "-o", "args="])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| line.contains("--daemon-child") && line.contains(&id))
    };
    assert!(
        listed(),
        "the id {id} is not in the arguments of the daemon"
    );
}

#[tokio::test]
async fn detach_closes_the_endpoint_of_the_daemon() {
    let runtime = runtime_dir();
    let client = Identity::generate();
    let launched = launch(&runtime, &client, free_range(), "cat");
    let (mut tx, mut rx, _conn) = open(&client, &launched.connect).await.unwrap();
    send(
        &mut tx,
        ClientFrame::Hello(Hello::Start {
            size: size(),
            env: Env::default(),
            agent: false,
        }),
    )
    .await;
    send(&mut tx, ClientFrame::Input(b"x\n".to_vec())).await;
    let mut chunk = [0u8; 64];
    timeout(Duration::from_secs(10), rx.read(&mut chunk))
        .await
        .unwrap()
        .unwrap();

    send(&mut tx, ClientFrame::Detach).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert!(!reachable(&client, &launched.connect).await);
}

#[test]
fn bad_pin_line_is_refused_without_output() {
    let runtime = runtime_dir();
    for stdin in ["garbage\n", "", "SSJ PIN abc\n"] {
        let (status, stdout, stderr, _) = run_bootstrap(&runtime, stdin, free_range(), "cat");
        assert_eq!(status.code(), Some(2), "{stdin:?}");
        assert!(stdout.is_empty(), "{stdin:?}");
        assert!(!stderr.is_empty(), "{stdin:?}");
    }
}

#[test]
fn single_port_range_is_used_and_a_busy_range_is_reported() {
    let runtime = runtime_dir();
    let client = Identity::generate();
    let range = free_range();
    let launched = launch(&runtime, &client, range, "cat");
    assert_eq!(launched.connect.udp, Some(range.0));

    // the port is taken by the daemon now, so a second server finds nothing.
    let pin = format_pin(&client.fingerprint());
    let (status, stdout, stderr, _) = run_bootstrap(&runtime, &pin, range, "cat");
    assert_eq!(status.code(), Some(1));
    assert!(stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&stderr).contains("no free UDP port")
            && String::from_utf8_lossy(&stderr).contains("port_range = \"0\""),
        "{}",
        String::from_utf8_lossy(&stderr)
    );
}

#[test]
fn port_range_zero_takes_any_port() {
    let runtime = runtime_dir();
    let client = Identity::generate();
    let first = launch(&runtime, &client, (0, 0), "cat");
    let second = launch(&runtime, &client, (0, 0), "cat");
    assert_ne!(first.connect.udp, None);
    assert_ne!(second.connect.udp, None);
    assert_ne!(first.connect.udp, second.connect.udp);
}

#[test]
fn config_file_is_validated_and_the_server_refuses_a_bad_one() {
    use std::os::unix::fs::PermissionsExt;

    let runtime = runtime_dir();
    let config_home = runtime_dir();
    std::fs::create_dir_all(config_home.join("ssj")).unwrap();
    let file = config_home.join("ssj/server.toml");
    std::fs::write(&file, "detached_timeout = 60\nport_range = \"1024:1024\"\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let start = |extra: &[&str]| {
        let mut command = server_command(&runtime);
        command.env("XDG_CONFIG_HOME", &config_home);
        let port = free_port();
        command.args([
            "--shell",
            "/bin/sh",
            "--shell-arg",
            "-c",
            "--shell-arg",
            "cat",
        ]);
        command.args(["--port-range", &format!("{port}:{port}")]);
        command.args(extra);
        use std::io::Write;
        use std::process::Stdio;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_locked()
            .unwrap();
        let pin = format_pin(&Identity::generate().fingerprint());
        // a server that refuses its config exits without reading the pin, and the write then
        // fails with a broken pipe, which is the very thing that is tested.
        let _ = child.stdin.take().unwrap().write_all(pin.as_bytes());
        child.wait_with_output().unwrap()
    };

    // the flag for the port range wins, so the unusable 1024 of the file is not tried.
    let ok = start(&[]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // a broken file stops the server before it does anything.
    std::fs::write(&file, "port_range = 5\n").unwrap();
    let broken = start(&[]);
    assert_eq!(broken.status.code(), Some(2));
    assert!(broken.stdout.is_empty());
    assert!(String::from_utf8_lossy(&broken.stderr).contains("port_range: invalid type"));
    // the variables follow AcceptEnv of sshd, and the file has no key for them.
    std::fs::write(&file, "accept_env = [\"TERM\"]\n").unwrap();
    let gone = start(&[]);
    assert_eq!(gone.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&gone.stderr).contains("unknown field `accept_env`"));

    // a file that others can write is refused.
    std::fs::write(&file, "").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let writable = start(&[]);
    assert_eq!(writable.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&writable.stderr).contains("can be changed by others"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_env_of_sshd_decides_which_client_variables_reach_the_shell() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let runtime = runtime_dir();
    let config_home = runtime_dir();
    std::fs::create_dir_all(config_home.join("ssj")).unwrap();
    let sshd_config = config_home.join("sshd_config");
    std::fs::write(&sshd_config, "AcceptEnv ONLY_THIS\n").unwrap();
    let file = config_home.join("ssj/server.toml");
    let line = format!("sshd_config = \"{}\"\n", sshd_config.display());
    std::fs::write(&file, line).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let client = Identity::generate();
    let port = free_port();
    let mut command = server_command(&runtime);
    command
        .env("XDG_CONFIG_HOME", &config_home)
        .args([
            "--shell",
            "/bin/sh",
            "--shell-arg",
            "-c",
            "--shell-arg",
            "env",
        ])
        .args(["--port-range", &format!("{port}:{port}")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn_locked().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format_pin(&client.fingerprint()).as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let connect = ssj_proto::bootstrap::parse_connect(&output.stdout)
        .unwrap()
        .unwrap();

    let (mut tx, mut rx, _conn) = open(&client, &connect).await.unwrap();
    let env = Env::new(vec![
        ("ONLY_THIS".into(), "yes".into()),
        ("TERM".into(), "xterm-x".into()),
    ])
    .unwrap();
    send(
        &mut tx,
        ClientFrame::Hello(Hello::Start {
            size: size(),
            env,
            agent: false,
        }),
    )
    .await;
    let (shown, _) = read_until(&mut rx, |_| false).await;

    assert!(shown.contains("ONLY_THIS=yes"), "{shown}");
    // TERM comes with the terminal in `ssh`, and so here too.
    assert!(shown.contains("TERM=xterm-x"), "{shown}");
}

// a client of a master asks for a session through it: the session of the master asks the server
// for another one beside it, which starts as one of a login would, without a login.
#[tokio::test]
async fn a_session_asks_the_server_for_another_beside_it() {
    use ssj_proto::bootstrap::{Launch, parse_connect};
    let runtime = runtime_dir();
    let client = Identity::generate();
    // two ports: the session beside the first takes the next one of the same range.
    let (port, next) = (free_port(), free_port());
    let range = (port.min(next), port.max(next));
    let launched = launch(&runtime, &client, range, "read x; exit 0");
    let (mut tx, mut rx, _conn) = open(&client, &launched.connect).await.unwrap();
    let start = Hello::Start {
        size: size(),
        env: Env::default(),
        agent: false,
    };
    send(&mut tx, ClientFrame::Hello(start.clone())).await;
    let launch = Launch {
        program: Program::Command("echo sibling-$((6*7)); exit 5".to_owned()),
        terminal: true,
        compress: false,
    };
    let spawn = ClientFrame::Spawn {
        request: 7,
        size: size(),
        env: Env::default(),
        launch,
    };
    send(&mut tx, spawn).await;
    let line = spawned(&mut rx, 7)
        .await
        .expect("the server started no session");
    // the frame has the line without its newline.
    let line = format!("{line}\n");
    let connect = parse_connect(line.as_bytes())
        .unwrap()
        .expect("a connect line");
    assert!(connect.new);
    assert_ne!(connect.id, launched.connect.id);
    // the client of the first session is the one that may connect.
    let (mut tx, mut rx, _conn) = open(&client, &connect).await.unwrap();
    send(&mut tx, ClientFrame::Hello(start)).await;
    let (output, exit) = read_until(&mut rx, |_| false).await;
    assert!(output.contains("sibling-42"), "{output}");
    assert_eq!(exit, Some(ExitStatus::Code(5)));
}

/// Reads frames until the answer for the session of `request`: its connect line, or `None`.
async fn spawned(rx: &mut quinn::RecvStream, request: u32) -> Option<String> {
    use ssj_proto::{ServerFrame, decode_server};
    let mut buf = Vec::new();
    timeout(Duration::from_secs(20), async {
        loop {
            let mut chunk = [0u8; 4096];
            let n = rx.read(&mut chunk).await.ok()??;
            buf.extend_from_slice(&chunk[..n]);
            while let Some((frame, used)) = decode_server(&buf).unwrap() {
                buf.drain(..used);
                match frame {
                    ServerFrame::Spawned {
                        request: r,
                        connect,
                    } if r == request => {
                        return Some(connect);
                    }
                    ServerFrame::SpawnFailed { request: r, reason } if r == request => {
                        panic!("{reason}")
                    }
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("timed out")
}
