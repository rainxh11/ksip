use ksip_sip::ParseLimits;
use ksip_transport::framing::{FrameError, StreamDecoder, StreamEvent};

fn make_decoder() -> StreamDecoder {
    StreamDecoder::new(ParseLimits::default(), 131_070, 8).unwrap()
}
fn message(length: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("MESSAGE sip:test@localhost SIP/2.0\r\n{length}\r\n\r\n").into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn fragmented_binary_body_and_compact_length() {
    let input = message("l: 4", &[0, 255, 13, 10]);
    for split in 0..=input.len() {
        let mut decoder = make_decoder();
        let mut events = decoder.feed(&input[..split]).unwrap();
        events.extend(decoder.feed(&input[split..]).unwrap());
        assert!(matches!(&events[..], [StreamEvent::Message(m)] if m.body() == [0, 255, 13, 10]));
    }
}

#[test]
fn coalesced_frames_keepalives_and_backpressure() {
    let one = message("Content-Length: 0", b"");
    let mut input = b"\r\n\r\n".to_vec();
    input.extend_from_slice(&one);
    input.extend_from_slice(&one);
    let mut decoder = StreamDecoder::new(ParseLimits::default(), 65_535, 2).unwrap();
    assert_eq!(
        decoder.feed(&input).unwrap(),
        vec![StreamEvent::KeepAlive, StreamEvent::KeepAlive]
    );
    assert_eq!(decoder.feed(b"").unwrap().len(), 2);
    assert_eq!(decoder.buffered_bytes(), 0);
}

#[test]
fn missing_duplicate_invalid_and_overflow_lengths_close_decoder() {
    for line in [
        "X: y",
        "Content-Length: 0\r\nl: 0",
        "l: +1",
        "l: 1,1",
        "l: 999999999999999999999999999999",
    ] {
        let mut decoder = make_decoder();
        assert_eq!(
            decoder.feed(&message(line, b"")),
            Err(FrameError::InvalidLength)
        );
        assert_eq!(decoder.feed(b""), Err(FrameError::Closed));
    }
}

#[test]
fn oversized_headers_bodies_and_buffers_are_rejected() {
    let mut decoder = make_decoder();
    assert_eq!(
        decoder.feed(&vec![b'x'; 16_384]),
        Err(FrameError::HeaderLimit)
    );
    let mut decoder = make_decoder();
    assert_eq!(
        decoder.feed(&message("Content-Length: 49153", b"")),
        Err(FrameError::MessageTooLarge)
    );
    let mut decoder = make_decoder();
    assert_eq!(
        decoder.feed(&vec![0; 131_071]),
        Err(FrameError::BufferLimit)
    );
}

#[test]
fn partial_crlf_and_incomplete_header_remain_buffered() {
    let mut decoder = make_decoder();
    assert!(decoder.feed(b"\r").unwrap().is_empty());
    assert_eq!(decoder.feed(b"\n").unwrap(), vec![StreamEvent::KeepAlive]);
    assert!(
        decoder
            .feed(b"OPTIONS sip:test@localhost SIP/2.0\r\n")
            .unwrap()
            .is_empty()
    );
    assert_eq!(decoder.feed(b"Content-Length: 0\r\n\r\n").unwrap().len(), 1);
}
