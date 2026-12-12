use ssj_client::socks::request;
use ssj_proto::stream::Target;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

/// Sends `asked` to [`request`], and returns its result, its answer, and what it left unread.
async fn ask(asked: &[u8]) -> (Result<Target, String>, Vec<u8>, Vec<u8>) {
    let (mut client, mut server) = duplex(4096);
    client.write_all(asked).await.unwrap();
    let result = request(&mut server).await.map_err(|e| e.to_string());
    drop(server.shutdown().await);
    let mut answer = Vec::new();
    client.shutdown().await.unwrap();
    client.read_to_end(&mut answer).await.unwrap();
    let mut rest = Vec::new();
    server.read_to_end(&mut rest).await.unwrap();
    (result, answer, rest)
}

fn tcp(host: &str, port: u16) -> Target {
    Target::Tcp {
        host: host.to_owned(),
        port,
    }
}

#[tokio::test]
async fn the_requests_of_socks_4_4a_and_5_name_their_targets() {
    let v5_ok = vec![5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for (asked, target, answer) in [
        // SOCKS 4 with a user name, and 4a with a host name after it.
        (
            b"\x04\x01\x00\x50\x0a\x00\x00\x01me\x00".to_vec(),
            tcp("10.0.0.1", 80),
            vec![0, 0x5a, 0, 0x50, 10, 0, 0, 1],
        ),
        (
            b"\x04\x01\x01\xbb\x00\x00\x00\x01\x00db.lan\x00".to_vec(),
            tcp("db.lan", 443),
            vec![0, 0x5a, 1, 0xbb, 0, 0, 0, 1],
        ),
        // SOCKS 5 with an IPv4 address, a host name, and an IPv6 address.
        (
            b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x16".to_vec(),
            tcp("127.0.0.1", 22),
            v5_ok.clone(),
        ),
        (
            b"\x05\x02\x02\x00\x05\x01\x00\x03\x06db.lan\x15\x38".to_vec(),
            tcp("db.lan", 5432),
            v5_ok.clone(),
        ),
        (
            [
                &b"\x05\x01\x00\x05\x01\x00\x04"[..],
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                b"\x00\x50",
            ]
            .concat(),
            tcp("::1", 80),
            v5_ok.clone(),
        ),
    ] {
        let (result, got, rest) = ask(&[&asked[..], b"GET /"].concat()).await;
        assert_eq!(result, Ok(target), "{asked:?}");
        assert_eq!(got, answer, "{asked:?}");
        // what the program sends after the request belongs to the stream.
        assert_eq!(rest, b"GET /", "{asked:?}");
    }
}

#[tokio::test]
async fn what_ssh_does_not_take_is_refused_with_the_answer_of_socks() {
    for (asked, answer) in [
        // SOCKS 5 with a password only, and with the commands BIND and UDP ASSOCIATE.
        (b"\x05\x01\x02".to_vec(), vec![5, 0xff]),
        (
            b"\x05\x01\x00\x05\x02\x00\x01\x7f\x00\x00\x01\x00\x16".to_vec(),
            vec![5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0],
        ),
        (
            b"\x05\x01\x00\x05\x03\x00\x01\x7f\x00\x00\x01\x00\x16".to_vec(),
            vec![5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0],
        ),
        // SOCKS 4 BIND, and a version that does not exist.
        (
            b"\x04\x02\x00\x50\x0a\x00\x00\x01\x00".to_vec(),
            vec![0, 0x5b, 0, 0, 0, 0, 0, 0],
        ),
        (b"\x06\x01\x00".to_vec(), vec![]),
    ] {
        let (result, got, _) = ask(&asked).await;
        assert!(result.is_err(), "{asked:?}: {result:?}");
        assert_eq!(got, answer, "{asked:?}");
    }
}
