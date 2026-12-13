use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use ssj_client::master::{BindError, Command, Idle, bind, serve};
use ssj_client::mux::Reply;
use ssj_proto::stream::{ListenAt, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// Returns a short directory, since socket paths are limited to about 100 bytes.
fn short_dir() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = PathBuf::from(format!("/tmp/ssjm-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the real `ssh -O` against the master at `path`.
async fn ask(path: &Path, words: &[&str]) -> Output {
    tokio::process::Command::new("ssh")
        .args(["-F", "/dev/null", "-S"])
        .arg(path)
        .args(words)
        .arg("somehost")
        .output()
        .await
        .unwrap()
}

/// Whether the real `ssh` knows `-O command`, which OpenSSH before 10 lacks for `conninfo`.
fn knows(command: &str) -> bool {
    let output = std::process::Command::new("ssh")
        .args([
            "-F",
            "/dev/null",
            "-S",
            "/nonexistent/ctl",
            "-O",
            command,
            "somehost",
        ])
        .output()
        .unwrap();
    !String::from_utf8_lossy(&output.stderr).contains("Invalid multiplex command")
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn the_real_ssh_asks_an_ssj_master_with_o() {
    let dir = short_dir();
    let path = dir.join("ctl");
    let socket = bind(&path).unwrap();
    assert!(matches!(bind(&path), Err(BindError::Exists)));
    let (accepted, mut connections) = mpsc::channel(8);
    let (session, mut commands) = mpsc::channel(8);
    let master = tokio::spawn(serve(
        socket,
        accepted,
        Default::default(),
        session,
        None,
        Vec::new(),
        Idle::Stays,
    ));

    let checked = ask(&path, &["-O", "check"]).await;
    assert!(checked.status.success(), "{checked:?}");
    let said = String::from_utf8_lossy(&checked.stderr);
    assert!(
        said.contains(&format!("pid={}", std::process::id())),
        "{said}"
    );

    // `chaninfo` is not in every `ssh`.
    for (asked, wanted) in [("conninfo", "  transport udp\n  -> 192.0.2.7:60001\n")] {
        if !knows(asked) {
            continue;
        }
        let asking = tokio::spawn({
            let path = path.clone();
            async move { ask(&path, &["-O", asked]).await }
        });
        match timeout(Duration::from_secs(5), commands.recv())
            .await
            .unwrap()
        {
            Some(Command::Describe { reply }) => {
                let description = ssj_client::master::Description {
                    session: "abcdef012345".to_owned(),
                    transport: Some("udp".to_owned()),
                    peer: Some("192.0.2.7:60001".parse().unwrap()),
                    streams: 3,
                };
                reply.send(description).unwrap();
            }
            other => panic!("{other:?}"),
        }
        let output = asking.await.unwrap();
        assert!(output.status.success(), "{output:?}");
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(said.contains("session abcdef012345"), "{said}");
        assert!(said.contains(wanted), "{said}");
    }

    // the master listens for a local forward until `-O cancel`.
    let port = free_port();
    let forward = format!("{port}:127.0.0.1:7");
    for _ in 0..2 {
        let opened = ask(&path, &["-O", "forward", "-L", &forward]).await;
        assert!(opened.status.success(), "{opened:?}");
    }
    let _client = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (target, _) = timeout(Duration::from_secs(5), connections.recv())
        .await
        .unwrap()
        .unwrap();
    let wanted = Target::Tcp {
        host: "127.0.0.1".to_owned(),
        port: 7,
    };
    assert_eq!(target, wanted);
    let cancelled = ask(&path, &["-O", "cancel", "-L", &forward]).await;
    assert!(cancelled.status.success(), "{cancelled:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    );

    // the session handles a remote forward and answers `ssh`.
    let asking = tokio::spawn({
        let path = path.clone();
        async move { ask(&path, &["-O", "forward", "-R", "0:localhost:22"]).await }
    });
    match timeout(Duration::from_secs(5), commands.recv())
        .await
        .unwrap()
    {
        Some(Command::OpenRemote {
            id,
            at,
            target,
            reply,
        }) => {
            assert_eq!(
                at,
                ListenAt::Tcp {
                    host: None,
                    port: 0
                }
            );
            let wanted = Target::Tcp {
                host: "localhost".to_owned(),
                port: 22,
            };
            assert_eq!(target, wanted);
            reply.send(Reply::RemotePort { id, port: 5555 }).unwrap();
        }
        other => panic!("{other:?}"),
    }
    let opened = asking.await.unwrap();
    assert!(opened.status.success(), "{opened:?}");
    assert_eq!(String::from_utf8_lossy(&opened.stdout), "5555\n");

    let ended = ask(&path, &["-O", "exit"]).await;
    assert!(ended.status.success(), "{ended:?}");
    let command = timeout(Duration::from_secs(5), commands.recv())
        .await
        .unwrap();
    assert!(matches!(command, Some(Command::Terminate)), "{command:?}");

    let stopped = ask(&path, &["-O", "stop"]).await;
    assert!(stopped.status.success(), "{stopped:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!path.exists());
    // the master ends with the session.
    drop(commands);
    timeout(Duration::from_secs(5), master)
        .await
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_session_through_the_master_is_refused_and_ssh_connects_on_its_own() {
    let dir = short_dir();
    let path = dir.join("ctl");
    let socket = bind(&path).unwrap();
    let (accepted, _connections) = mpsc::channel(8);
    let (session, _commands) = mpsc::channel(8);
    tokio::spawn(serve(
        socket,
        accepted,
        Default::default(),
        session,
        None,
        Vec::new(),
        Idle::Stays,
    ));
    let output = tokio::process::Command::new("ssh")
        .args(["-F", "/dev/null", "-o", "ConnectTimeout=2", "-S"])
        .arg(&path)
        .args(["nonexistent.invalid", "true"])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("session request failed"), "{said}");
    // the master refused, and `ssh` connected by itself.
    assert_eq!(output.status.code(), Some(255), "{said}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_forward_of_stdio_through_the_master_is_a_stream_of_its_session() {
    let dir = short_dir();
    let path = dir.join("ctl");
    let socket = bind(&path).unwrap();
    let (accepted, _connections) = mpsc::channel(8);
    let (session, mut commands) = mpsc::channel(8);
    tokio::spawn(serve(
        socket,
        accepted,
        Default::default(),
        session,
        None,
        Vec::new(),
        Idle::Stays,
    ));
    let mut ssh = tokio::process::Command::new("ssh")
        .args(["-F", "/dev/null", "-S"])
        .arg(&path)
        .args(["-W", "127.0.0.1:7", "somehost"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = ssh.stdin.take().unwrap();
    stdin.write_all(b"through the master\n").await.unwrap();
    drop(stdin);
    let command = timeout(Duration::from_secs(5), commands.recv())
        .await
        .unwrap();
    let Some(Command::OpenStream {
        target,
        mut socket,
        ended,
    }) = command
    else {
        panic!("{command:?}");
    };
    let wanted = Target::Tcp {
        host: "127.0.0.1".to_owned(),
        port: 7,
    };
    assert_eq!(target, wanted);
    // the session echoes the stream of stdin and stdout.
    let mut line = vec![0u8; 19];
    timeout(Duration::from_secs(5), socket.read_exact(&mut line))
        .await
        .unwrap()
        .unwrap();
    socket.write_all(&line).await.unwrap();
    socket.flush().await.unwrap();
    drop(socket);
    // the end of the stream ends `ssh`.
    drop(ended);
    let output = timeout(Duration::from_secs(5), ssh.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"through the master\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_channels_of_the_master_count_its_streams_and_clients() {
    use ssj_client::mux::{Request, encode_request};
    let dir = short_dir();
    let path = dir.join("ctl");
    let socket = bind(&path).unwrap();
    let (accepted, _connections) = mpsc::channel(8);
    let (session, mut commands) = mpsc::channel(8);
    let none = Vec::new();
    tokio::spawn(serve(
        socket,
        accepted,
        Default::default(),
        session,
        None,
        none,
        Idle::Stays,
    ));
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let mut packet = encode_request(&Request::Hello { version: 4 });
    packet.extend(encode_request(&Request::Info {
        id: 1,
        name: "channels".to_owned(),
    }));
    stream.write_all(&packet).await.unwrap();
    let Some(Command::Describe { reply }) = commands.recv().await else {
        panic!("no request");
    };
    let description = ssj_client::master::Description {
        session: "abcdef012345".to_owned(),
        transport: None,
        peer: None,
        streams: 2,
    };
    reply.send(description).unwrap();
    // the hello, then the answer.
    let mut read = Vec::new();
    while !String::from_utf8_lossy(&read).contains("sessions of clients") {
        let mut chunk = [0u8; 512];
        let n = timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "{read:?}");
        read.extend_from_slice(&chunk[..n]);
    }
    let said = String::from_utf8_lossy(&read);
    assert!(
        said.contains("  2 streams of forwards\n  0 forwards of clients\n"),
        "{said}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_master_with_nothing_to_carry_ends_after_stop_and_one_with_more_stays() {
    for (idle, ends) in [(Idle::Ends, true), (Idle::Stays, false)] {
        let dir = short_dir();
        let path = dir.join("ctl");
        let socket = bind(&path).unwrap();
        let (accepted, _connections) = mpsc::channel(8);
        let (session, mut commands) = mpsc::channel(8);
        let serve = serve(
            socket,
            accepted,
            Default::default(),
            session,
            None,
            Vec::new(),
            idle,
        );
        tokio::spawn(serve);
        let stopped = ask(&path, &["-O", "stop"]).await;
        assert!(stopped.status.success(), "{stopped:?}");
        let command = timeout(Duration::from_millis(500), commands.recv()).await;
        match (command, ends) {
            (Ok(Some(Command::Terminate)), true) | (Err(_), false) => {}
            (other, _) => panic!("{idle:?}: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
