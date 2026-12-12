// fuzz target. The first line is a comment, so that the file does not look like a script.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ssj_proto::stream::{Side, StreamEvent, Streams};
use ssj_proto::{ClientFrame, decode_client};

// feeds the frames of a client to the streams of a server, with the work of its sockets in
// between: nothing may panic, and a frame either has a meaning or is a violation.
fuzz_target!(|data: &[u8]| {
    let mut streams = Streams::new(Side::Server);
    let mut rest = data;
    while let Ok(Some((frame, used))) = decode_client(rest) {
        rest = &rest[used..];
        let ClientFrame::Stream(frame) = frame else {
            // a frame of another kind stands for a reconnect.
            streams.reconnect();
            continue;
        };
        let Ok(events) = streams.handle(frame) else {
            return;
        };
        for event in events {
            match event {
                StreamEvent::Open { id, .. } if id % 4 == 0 => streams.accept(id),
                StreamEvent::Open { id, .. } => streams.refuse(id, "no"),
                StreamEvent::Data { id, data } => {
                    streams.delivered(id, data.len() / 2);
                    let answer = streams.write(id, &data);
                    assert!(answer <= data.len());
                }
                StreamEvent::End(id) => streams.finish(id),
                _ => {}
            }
        }
        while let Some(frame) = streams.next_frame() {
            assert!(frame.valid());
        }
        streams.take_finished();
    }
});
