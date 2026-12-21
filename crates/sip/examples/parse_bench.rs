use ksip_sip::{Message, ParseLimits};
use std::{hint::black_box, time::Instant};
fn main() {
    let input = b"OPTIONS sip:health@example.test SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK1\r\nFrom: <sip:a@example.test>;tag=1\r\nTo: <sip:b@example.test>\r\nCall-ID: a@example.test\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    let limits = ParseLimits::default();
    let count = 100_000;
    let start = Instant::now();
    for _ in 0..count {
        black_box(Message::parse_datagram(black_box(input), &limits).unwrap());
    }
    println!(
        "{count} parses in {:?} ({} bytes each)",
        start.elapsed(),
        input.len()
    );
}
