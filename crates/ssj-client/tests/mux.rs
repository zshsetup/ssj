use ssj_client::mux::{
    Forward, ForwardKind, MAX_PACKET, Malformed, Reply, Request, UNIX_PORT, encode_reply,
    encode_request, is_ssj_hello, parse_request, take_packet,
};

fn round_trip(request: &Request) -> Request {
    let packet = encode_request(request);
    let (body, used) = take_packet(&packet).unwrap().unwrap();
    assert_eq!(used, packet.len());
    parse_request(body).unwrap()
}

#[test]
fn the_requests_of_ssh_are_read_as_they_are_written() {
    let forward = Forward {
        kind: ForwardKind::Remote,
        listen_host: "/tmp/remote.sock".to_owned(),
        listen_port: UNIX_PORT,
        connect_host: "localhost".to_owned(),
        connect_port: 22,
    };
    for request in [
        Request::Hello { version: 4 },
        Request::NewSession {
            id: 7,
            tty: true,
            subsystem: false,
            term: "xterm-256color".to_owned(),
            command: "cat data".to_owned(),
            env: vec!["LANG=C".to_owned(), "_XXX_TEST=blah".to_owned()],
        },
        Request::AliveCheck { id: 1 },
        Request::Terminate { id: 2 },
        Request::OpenForward {
            id: 3,
            forward: forward.clone(),
        },
        Request::CloseForward { id: 4, forward },
        Request::NewStdioForward {
            id: 5,
            host: "db".to_owned(),
            port: 5432,
        },
        Request::StopListening { id: 6 },
        Request::Info {
            id: 9,
            name: "connection".to_owned(),
        },
        // `MUX_C_PROXY`, which this master does not speak.
        Request::Other {
            kind: 0x1000_000f,
            id: 8,
        },
    ] {
        assert_eq!(round_trip(&request), request);
    }
}

#[test]
fn the_answers_have_the_layout_of_the_protocol() {
    assert_eq!(
        encode_reply(&Reply::Alive { id: 1, pid: 0x1234 }),
        [0, 0, 0, 12, 0x80, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0x12, 0x34]
    );
    assert_eq!(
        encode_reply(&Reply::Failure {
            id: 9,
            reason: "no".to_owned()
        }),
        [
            0, 0, 0, 14, 0x80, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0, 2, b'n', b'o'
        ]
    );
    // the hello names the extensions `info` and that of `ssj`, with empty values.
    let mut hello = vec![0, 0, 0, 42, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 4];
    hello.extend(b"info");
    hello.extend([0, 0, 0, 0, 0, 0, 0, 14]);
    hello.extend(b"ssj-master@ssj");
    hello.extend([0, 0, 0, 0]);
    assert_eq!(encode_reply(&Reply::Hello), hello);
    assert!(is_ssj_hello(&hello[4..]));
    assert!(!is_ssj_hello(&[0, 0, 0, 1, 0, 0, 0, 4]));
}

#[test]
fn packets_wait_for_their_end_and_broken_ones_are_refused() {
    let packet = encode_request(&Request::AliveCheck { id: 1 });
    for cut in 0..packet.len() {
        assert_eq!(take_packet(&packet[..cut]), Ok(None), "{cut}");
    }
    let too_long = u32::try_from(MAX_PACKET + 1).unwrap().to_be_bytes();
    assert_eq!(take_packet(&too_long), Err(Malformed));
    assert_eq!(take_packet(&[0, 0, 0, 2, 0, 0]), Err(Malformed));
    // a string that runs past the end, and a forward of an unknown kind.
    assert_eq!(
        parse_request(&[0x10, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 9]),
        Err(Malformed)
    );
    let mut bad = encode_request(&Request::OpenForward {
        id: 1,
        forward: Forward {
            kind: ForwardKind::Local,
            listen_host: String::new(),
            listen_port: 1,
            connect_host: String::new(),
            connect_port: 2,
        },
    });
    bad[15] = 9;
    assert_eq!(parse_request(&bad[4..]), Err(Malformed));
}
