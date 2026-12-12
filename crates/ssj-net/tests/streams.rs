use std::time::Duration;

use ssj_net::streams::Hub;
use ssj_proto::stream::{Side, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;

/// The bytes that the program sends, the same on every run.
fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n * 7 + n / 251) as u8).collect()
}

/// Sends `data` into the socket, closes its sending half, and returns all that comes back.
fn program(mut socket: DuplexStream, data: Vec<u8>) -> JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(&mut socket);
        let send = async {
            writer.write_all(&data).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let mut back = Vec::new();
        let receive = reader.read_to_end(&mut back);
        let (_, read) = tokio::join!(send, receive);
        read.unwrap();
        back
    })
}

/// Sends back what comes in, then closes, as a target that echoes.
fn echo(socket: DuplexStream) {
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(socket);
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
        writer.shutdown().await.unwrap();
    });
}

/// Moves the frames of one hub to the other, and connects what the other opens to an echo.
/// Returns how many went.
fn carry(from: &mut Hub, to: &mut Hub) -> usize {
    let mut moved = 0;
    while let Some(frame) = from.next_frame() {
        moved += 1;
        for (id, target) in to.handle(frame).unwrap().opens {
            assert_eq!(
                target,
                Target::Tcp {
                    host: "target".to_owned(),
                    port: 7
                }
            );
            let (socket, far) = duplex(16 * 1024);
            to.connected(id, socket);
            echo(far);
        }
    }
    moved
}

#[tokio::test]
async fn sockets_on_both_sides_exchange_their_bytes_across_lost_connections() {
    let (mut client, mut server) = (Hub::new(Side::Client), Hub::new(Side::Server));
    let mut programs = Vec::new();
    for n in 0..3 {
        let (socket, far) = duplex(16 * 1024);
        let target = Target::Tcp {
            host: "target".to_owned(),
            port: 7,
        };
        client.open(target, socket).unwrap();
        let data = bytes(1_000_000 + n);
        programs.push((program(far, data.clone()), data));
    }
    let (mut moved, mut breaks) = (0, 0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !(programs.iter().all(|(p, _)| p.is_finished()) && client.is_empty() && server.is_empty())
    {
        assert!(tokio::time::Instant::now() < deadline, "the streams hang");
        tokio::select! {
            (id, event) = client.event() => client.apply(id, event),
            (id, event) = server.event() => server.apply(id, event),
            () = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
        moved += carry(&mut client, &mut server);
        // the connection breaks after every 150 frames, four times: what is on the way is lost.
        if breaks < 4 && moved > 150 * (breaks + 1) {
            breaks += 1;
            while client.next_frame().is_some() || server.next_frame().is_some() {}
            client.reconnect();
            server.reconnect();
        }
        moved += carry(&mut server, &mut client);
    }
    assert_eq!(breaks, 4);
    for (program, data) in programs {
        assert!(program.await.unwrap() == data, "the echo differs");
    }
}
