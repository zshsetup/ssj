use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use ssj_client::master::{BindError, Command, bind, serve};
use ssj_client::mux::{Reply, Request, encode_request};
use ssj_proto::stream::{ListenAt, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// A short directory, since the path of a socket is limited to about 100 bytes.
fn short_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let dir = PathBuf::from(format!("/tmp/ssjm-{}-{nanos}", std::process::id()));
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
    let master = tokio::spawn(serve(socket, accepted, Default::default(), session));

    let checked = ask(&path, &["-O", "check"]).await;
    assert!(checked.status.success(), "{checked:?}");
    let said = String::from_utf8_lossy(&checked.stderr);
    assert!(
        said.contains(&format!("pid={}", std::process::id())),
        "{said}"
    );

    // a local forward of `-O forward` listens in the master, and `-O cancel` ends it.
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

    // a remote forward goes to the session, whose answer reaches `ssh`.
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
async fn a_session_through_the_master_is_refused_and_the_talk_goes_on() {
    let dir = short_dir();
    let path = dir.join("ctl");
    let socket = bind(&path).unwrap();
    let (accepted, _connections) = mpsc::channel(8);
    let (session, _commands) = mpsc::channel(8);
    tokio::spawn(serve(socket, accepted, Default::default(), session));

    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let mut packet = encode_request(&Request::Hello { version: 4 });
    packet.extend(encode_request(&Request::NewSession {
        id: 1,
        tty: false,
        subsystem: false,
        term: String::new(),
        command: "true".to_owned(),
        env: Vec::new(),
    }));
    // the three bytes that carry the descriptors of the session.
    packet.extend([0, 0, 0]);
    packet.extend(encode_request(&Request::AliveCheck { id: 2 }));
    stream.write_all(&packet).await.unwrap();
    let mut read = Vec::new();
    let wanted_len = 12 + 4 + 8 + 4 + 52 + 4 + 12;
    while read.len() < wanted_len {
        let mut chunk = [0u8; 256];
        let n = timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "the master ended the talk: {read:?}");
        read.extend_from_slice(&chunk[..n]);
    }
    // the hello, the failure of the session, and the answer to the check after it.
    assert_eq!(read[4..8], [0, 0, 0, 1]);
    assert_eq!(read[16..20], [0x80, 0, 0, 3]);
    let alive = ssj_client::mux::encode_reply(&Reply::Alive {
        id: 2,
        pid: std::process::id(),
    });
    assert!(read.ends_with(&alive), "{read:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
