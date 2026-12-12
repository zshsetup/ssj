use std::collections::{BTreeMap, VecDeque};

use ssj_proto::stream::{
    Side, StreamEvent, StreamFrame, StreamId, Streams, Target, Violation, WINDOW,
};

/// xorshift, so the test needs no dependency and is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// The bytes that the local socket of stream `id` sends on side `side`, the same on every run.
fn source(side: Side, id: StreamId, len: usize) -> Vec<u8> {
    let mut rng = Rng(0x2545f4914f6cdd1d ^ (u64::from(id) << 1 | (side == Side::Server) as u64));
    (0..len).map(|_| rng.next() as u8).collect()
}

/// One side with its local sockets: what each sends, and what each has taken.
struct Peer {
    side: Side,
    streams: Streams,
    /// What the socket of a stream still has to send.
    to_send: BTreeMap<StreamId, VecDeque<u8>>,
    /// Bytes that arrived and that the socket has not taken yet.
    pending: BTreeMap<StreamId, VecDeque<u8>>,
    /// What the socket took.
    taken: BTreeMap<StreamId, Vec<u8>>,
    ended: Vec<StreamId>,
    closed: Vec<StreamId>,
    refused: Vec<(StreamId, String)>,
    /// What each stream of the other side sends back, in bytes.
    answer_len: usize,
}

impl Peer {
    fn new(side: Side, answer_len: usize) -> Self {
        Self {
            side,
            streams: Streams::new(side),
            to_send: BTreeMap::new(),
            pending: BTreeMap::new(),
            taken: BTreeMap::new(),
            ended: Vec::new(),
            closed: Vec::new(),
            refused: Vec::new(),
            answer_len,
        }
    }

    fn open(&mut self, len: usize) -> StreamId {
        let id = self
            .streams
            .open(Target::Tcp {
                host: "target".to_owned(),
                port: 1,
            })
            .unwrap();
        self.to_send.insert(id, source(self.side, id, len).into());
        id
    }

    fn handle(&mut self, frame: StreamFrame) -> Result<(), Violation> {
        for event in self.streams.handle(frame)? {
            match event {
                StreamEvent::Open { id, .. } => {
                    self.streams.accept(id);
                    let answer = source(self.side, id, self.answer_len);
                    self.to_send.insert(id, answer.into());
                }
                StreamEvent::Data { id, data } => self.pending.entry(id).or_default().extend(data),
                StreamEvent::End(id) => self.ended.push(id),
                StreamEvent::Closed(id) => self.closed.push(id),
                StreamEvent::Refused { id, reason } => self.refused.push((id, reason)),
                StreamEvent::Opened(_) | StreamEvent::Room(_) => {}
            }
        }
        Ok(())
    }

    /// Lets the sockets write what fits and take a part of what waits, as slow sockets would.
    fn work(&mut self, rng: &mut Rng) {
        for (&id, bytes) in &mut self.to_send {
            if bytes.is_empty() {
                self.streams.finish(id);
                continue;
            }
            let chunk: Vec<u8> = bytes
                .iter()
                .take(1 + rng.below(70_000) as usize)
                .copied()
                .collect();
            let n = self.streams.write(id, &chunk);
            bytes.drain(..n);
            if bytes.is_empty() {
                self.streams.finish(id);
            }
        }
        for (&id, bytes) in &mut self.pending {
            let n = (rng.below(90_000) as usize).min(bytes.len());
            self.taken.entry(id).or_default().extend(bytes.drain(..n));
            self.streams.delivered(id, n);
        }
        self.closed.extend(self.streams.take_finished());
    }
}

/// Moves up to `n` frames from one side to the other, and returns how many went.
fn send(from: &mut Peer, to: &mut Peer, n: u64) -> u64 {
    let mut sent = 0;
    while sent < n {
        let has = from.streams.has_frames();
        let Some(frame) = from.streams.next_frame() else {
            assert!(!has, "has_frames promised a frame");
            break;
        };
        assert!(has, "has_frames missed a frame");
        to.handle(frame).unwrap();
        sent += 1;
    }
    sent
}

/// Moves frames both ways, a few at a time, until neither side has anything to say.
fn exchange(a: &mut Peer, b: &mut Peer, rng: &mut Rng) {
    let busy = |p: &Peer| {
        p.to_send.values().any(|b| !b.is_empty()) || p.pending.values().any(|b| !b.is_empty())
    };
    for _ in 0..1_000_000 {
        a.work(rng);
        b.work(rng);
        let moved = send(a, b, 1 + rng.below(8)) + send(b, a, 1 + rng.below(8));
        if moved == 0 && !busy(a) && !busy(b) && a.streams.is_empty() && b.streams.is_empty() {
            return;
        }
    }
    panic!(
        "the streams did not finish: {:#?} {:#?}",
        a.streams, b.streams
    );
}

#[test]
fn the_bytes_and_the_ends_arrive_in_both_directions() {
    let mut rng = Rng(1);
    let (mut client, mut server) = (Peer::new(Side::Client, 0), Peer::new(Side::Server, 5000));
    let id = client.open(3000);
    exchange(&mut client, &mut server, &mut rng);
    assert_eq!(server.taken[&id], source(Side::Client, id, 3000));
    assert_eq!(client.taken[&id], source(Side::Server, id, 5000));
    assert_eq!(
        (client.ended.clone(), server.ended.clone()),
        (vec![id], vec![id])
    );
    assert_eq!(
        (client.closed.clone(), server.closed.clone()),
        (vec![id], vec![id])
    );
}

#[test]
fn streams_survive_lost_connections_byte_for_byte() {
    for seed in 1..=20_u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15));
        let (mut client, mut server) =
            (Peer::new(Side::Client, 0), Peer::new(Side::Server, 700_000));
        let ids: Vec<StreamId> = (0..4).map(|n| client.open(100_000 * n + 1)).collect();
        // streams that the server opens too, as for `-R`.
        let back: Vec<StreamId> = (0..2).map(|_| server.open(400_000)).collect();
        // the connection breaks again and again while the streams run, then holds.
        for _ in 0..rng.below(12) {
            let cut = rng.below(200);
            for _ in 0..rng.below(50) {
                client.work(&mut rng);
                server.work(&mut rng);
            }
            exchange_until_cut(&mut client, &mut server, &mut rng, cut);
        }
        exchange(&mut client, &mut server, &mut rng);
        for (n, &id) in ids.iter().enumerate() {
            let sent = source(Side::Client, id, 100_000 * n + 1);
            assert!(
                server.taken[&id] == sent,
                "seed {seed}: stream {id} to the server"
            );
            let answer = source(Side::Server, id, 700_000);
            assert!(
                client.taken[&id] == answer,
                "seed {seed}: stream {id} to the client"
            );
        }
        for &id in &back {
            assert!(
                client.taken[&id] == source(Side::Server, id, 400_000),
                "seed {seed}"
            );
        }
        assert!(client.streams.is_empty() && server.streams.is_empty());
    }
}

/// Moves frames until `cut` frames went, then breaks the connection: what is on the way is
/// lost, and both sides reconnect.
fn exchange_until_cut(a: &mut Peer, b: &mut Peer, rng: &mut Rng, cut: u64) {
    let mut left = cut;
    while left > 0 {
        a.work(rng);
        b.work(rng);
        let there = send(a, b, 1);
        let back = if left > there { send(b, a, 1) } else { 0 };
        if there + back == 0 {
            break;
        }
        left = left.saturating_sub(there + back);
    }
    // frames that one side has made but not sent are lost with the connection.
    let _ = (a.streams.next_frame(), b.streams.next_frame());
    a.streams.reconnect();
    b.streams.reconnect();
}

#[test]
fn a_full_window_stops_the_writer_until_the_other_socket_takes_the_bytes() {
    let (mut client, mut server) = (Streams::new(Side::Client), Streams::new(Side::Server));
    let id = client
        .open(Target::Unix("/run/app.sock".to_owned()))
        .unwrap();
    let big = vec![7; WINDOW as usize + 1000];
    assert_eq!(client.write(id, &big), WINDOW as usize);
    assert_eq!(client.room(id), 0);
    let mut arrived = 0;
    while let Some(frame) = client.next_frame() {
        for event in server.handle(frame).unwrap() {
            if let StreamEvent::Data { data, .. } = event {
                arrived += data.len();
            }
        }
    }
    assert_eq!(arrived, WINDOW as usize);
    // the socket of the server took nothing, so there is nothing to acknowledge.
    assert!(server.next_frame().is_none());
    server.delivered(id, 100_000);
    let mut events = Vec::new();
    while let Some(frame) = server.next_frame() {
        events.extend(client.handle(frame).unwrap());
    }
    assert_eq!(events, [StreamEvent::Room(id)]);
    assert_eq!(client.room(id), 100_000);
}

#[test]
fn an_open_that_comes_again_for_a_gone_stream_is_closed() {
    let (mut client, mut server) = (Streams::new(Side::Client), Streams::new(Side::Server));
    let id = client
        .open(Target::Tcp {
            host: "db".to_owned(),
            port: 5432,
        })
        .unwrap();
    server.handle(client.next_frame().unwrap()).unwrap();
    server.refuse(id, "connection refused");
    // the refusal is lost with the connection, so the client opens again.
    client.reconnect();
    server.reconnect();
    let mut events = Vec::new();
    for _ in 0..4 {
        while let Some(frame) = client.next_frame() {
            server.handle(frame).unwrap();
        }
        while let Some(frame) = server.next_frame() {
            events.extend(client.handle(frame).unwrap());
        }
    }
    assert_eq!(events, [StreamEvent::Closed(id)]);
    assert!(client.is_empty() && server.is_empty());
}

#[test]
fn a_peer_that_breaks_the_rules_is_a_violation() {
    let open = |id| StreamFrame::Open {
        id,
        target: Target::Forward(0),
    };
    let data = |id, offset, len| StreamFrame::Data {
        id,
        offset,
        data: vec![1; len],
    };
    for (frames, what) in [
        (vec![open(1)], "the number of a stream of the server"),
        (vec![open(2)], "a number that skips one"),
        (
            vec![data(0, 0, 1)],
            "data for a stream that was never opened",
        ),
        (vec![open(0), data(0, 5, 1)], "data after a gap"),
        (
            vec![open(0), data(0, 0, 1), StreamFrame::End { id: 0, at: 0 }],
            "an end before the bytes that came",
        ),
        (
            vec![
                open(0),
                StreamFrame::Ack {
                    id: 0,
                    received: 1,
                    end: false,
                },
            ],
            "an acknowledgement of bytes never sent",
        ),
    ] {
        let mut server = Streams::new(Side::Server);
        let result: Result<Vec<_>, _> = frames.into_iter().map(|f| server.handle(f)).collect();
        assert_eq!(result, Err(Violation), "{what}");
    }
    // more than the window ahead of what the socket took.
    let mut server = Streams::new(Side::Server);
    server.handle(open(0)).unwrap();
    let mut offset = 0;
    while offset < WINDOW {
        server.handle(data(0, offset, 32 * 1024)).unwrap();
        offset += 32 * 1024;
    }
    assert_eq!(server.handle(data(0, offset, 1)), Err(Violation));
}
