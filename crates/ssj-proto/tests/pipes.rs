use ssj_proto::pipes::{BadRecord, Channel, MAX_RECORD_DATA, Parser, encode};

fn stream() -> Vec<u8> {
    let mut out = Vec::new();
    encode(Channel::Stdout, b"\0out\r\n", &mut out).unwrap();
    encode(Channel::Stderr, b"err\n", &mut out).unwrap();
    encode(Channel::Stdout, &[0xff; 300], &mut out).unwrap();
    out
}

/// What the parser hands out for `pieces`, with the data of neighbours on the same channel joined.
fn parse(pieces: &[&[u8]]) -> Result<Vec<(Channel, Vec<u8>)>, BadRecord> {
    let mut parser = Parser::new();
    let mut got: Vec<(Channel, Vec<u8>)> = Vec::new();
    for piece in pieces {
        parser.feed(piece, |channel, data| match got.last_mut() {
            Some((last, joined)) if *last == channel => joined.extend_from_slice(data),
            _ => got.push((channel, data.to_vec())),
        })?;
    }
    assert!(parser.at_boundary());
    Ok(got)
}

#[test]
fn records_come_out_in_order_wherever_the_stream_is_cut() {
    let stream = stream();
    let whole = parse(&[&stream]).unwrap();
    assert_eq!(
        whole,
        vec![
            (Channel::Stdout, b"\0out\r\n".to_vec()),
            (Channel::Stderr, b"err\n".to_vec()),
            (Channel::Stdout, vec![0xff; 300]),
        ]
    );
    for cut in 0..=stream.len() {
        let (a, b) = stream.split_at(cut);
        assert_eq!(parse(&[a, b]).unwrap(), whole, "cut at {cut}");
    }
    let bytes: Vec<&[u8]> = stream.chunks(1).collect();
    assert_eq!(parse(&bytes).unwrap(), whole);
}

#[test]
fn a_record_that_no_server_writes_is_refused() {
    let mut parser = Parser::new();
    assert_eq!(
        parser.feed(&[3, 0, 0, 0, 1, b'x'], |_, _| {}),
        Err(BadRecord)
    );
    let mut parser = Parser::new();
    assert_eq!(parser.feed(&[1, 0, 0, 0, 0], |_, _| {}), Err(BadRecord));
    let mut parser = Parser::new();
    let too_long = (MAX_RECORD_DATA as u32 + 1).to_be_bytes();
    let header = [2, too_long[0], too_long[1], too_long[2], too_long[3]];
    assert_eq!(parser.feed(&header, |_, _| {}), Err(BadRecord));
}

#[test]
fn empty_or_oversized_data_makes_no_record() {
    let mut out = b"keep".to_vec();
    assert!(encode(Channel::Stdout, b"", &mut out).is_err());
    assert!(encode(Channel::Stdout, &vec![0; MAX_RECORD_DATA + 1], &mut out).is_err());
    assert_eq!(out, b"keep");
}

#[test]
fn a_parser_between_records_and_inside_one_says_so() {
    let mut parser = Parser::new();
    assert!(parser.at_boundary());
    parser.feed(&[1, 0, 0], |_, _| {}).unwrap();
    assert!(!parser.at_boundary());
    parser.feed(&[0, 2, b'a'], |_, _| {}).unwrap();
    assert!(!parser.at_boundary());
    parser.feed(b"b", |_, _| {}).unwrap();
    assert!(parser.at_boundary());
}
