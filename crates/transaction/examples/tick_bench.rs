//! Reproducible, synthetic idle timer benchmark. No network or secrets.
use ksip_sip::{Message, ParseLimits};
use ksip_transaction::{Action, Config, Engine, RouteDecision};
use std::{hint::black_box, net::SocketAddr, time::Instant};
fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}
fn parse(bytes: &[u8]) -> Message {
    Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
}
fn main() {
    let mut e = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr("127.0.0.1:5061"),
        upstream: addr("127.0.0.1:5070"),
        alternate: Some(addr("127.0.0.1:5080")),
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 512,
    });
    for n in 0..128 {
        let request = format!(
            "INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-{n}\r\nFrom: <sip:a@sip.lab.invalid>;tag=a\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: {n}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@127.0.0.1:5061>\r\nContent-Length: 0\r\n\r\n"
        );
        let out = e.receive(parse(request.as_bytes()), addr("127.0.0.1:5061"), 0);
        let (id, rev) = out
            .actions
            .into_iter()
            .find_map(|a| {
                if let Action::Route { id, revision, .. } = a {
                    Some((id, revision))
                } else {
                    None
                }
            })
            .unwrap();
        let branches = e.complete_route(
            id,
            rev,
            RouteDecision::Fork {
                uri: "sip:100@asterisk-a.invalid".into(),
                parallel: true,
            },
            1,
        );
        for action in branches {
            let Action::Send { peer, bytes } = action else {
                continue;
            };
            let request = parse(&bytes);
            let response = String::from_utf8(request.local_response(486, "Busy Here").unwrap())
                .unwrap()
                .replace("Content-Length: 0\r\n\r\n", "Content-Length: 8192\r\n\r\n");
            let mut wire = response.into_bytes();
            wire.extend(std::iter::repeat_n(b'x', 8192));
            black_box(e.receive(parse(&wire), peer, 2));
        }
    }
    let rounds = 2000;
    let start = Instant::now();
    for _ in 0..rounds {
        black_box(e.tick(3));
    }
    println!(
        "groups=128 payload_bytes=8192 idle_ticks={rounds} elapsed_us={}",
        start.elapsed().as_micros()
    );
}
