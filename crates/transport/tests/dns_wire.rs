#![cfg(feature = "dns-hickory")]
use hickory_proto::{
    op::{Message, OpCode, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, CNAME, NAPTR, SRV},
    },
};
use ksip_transport::dns::{
    self, Authorization, Backend, Error, Request, Scheme, Transport, wire::UdpResolver,
};
use std::{
    net::{IpAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct Policy;
impl Authorization for Policy {
    fn host_allowed(&self, n: &str) -> bool {
        [
            "sip.lab.invalid",
            "_sip._udp.sip.lab.invalid",
            "node.lab.invalid",
        ]
        .contains(&n)
    }
    fn ip_allowed(&self, h: &str, ip: IpAddr) -> bool {
        h == "node.lab.invalid" && ip == "192.0.2.7".parse::<IpAddr>().unwrap()
    }
}
#[test]
fn isolated_dns_refresh_negative_ttl_and_exact_grants() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let addr = server.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let mode = Arc::new(AtomicU32::new(0));
    let observed = mode.clone();
    let queries = Arc::new(AtomicU32::new(0));
    let seen = queries.clone();
    let thread = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !signal.load(Ordering::Relaxed) {
            let Ok((size, peer)) = server.recv_from(&mut buf) else {
                continue;
            };
            seen.fetch_add(1, Ordering::Relaxed);
            let q = Message::from_vec(&buf[..size]).unwrap();
            let question = q.queries[0].clone();
            let mut response = Message::response(q.metadata.id, OpCode::Query);
            response.add_query(question.clone());
            let flag = observed.load(Ordering::Relaxed);
            if flag == 5 {
                thread::sleep(Duration::from_millis(40));
            }
            if flag == 1 {
                response.metadata.response_code = ResponseCode::NXDomain;
            } else if flag == 2 {
                response.metadata.truncation = true;
            } else if flag == 3 {
                response.add_answer(Record::from_rdata(
                    question.name.clone(),
                    5,
                    RData::CNAME(CNAME(Name::from_ascii("other.lab.invalid.").unwrap())),
                ));
            } else {
                let data = match question.query_type {
                    RecordType::NAPTR => Some(RData::NAPTR(NAPTR::new(
                        10,
                        1,
                        b"s".to_vec().into_boxed_slice(),
                        b"SIP+D2U".to_vec().into_boxed_slice(),
                        Vec::new().into_boxed_slice(),
                        Name::from_ascii("_sip._udp.sip.lab.invalid.").unwrap(),
                    ))),
                    RecordType::SRV => Some(RData::SRV(SRV::new(
                        0,
                        0,
                        5060,
                        Name::from_ascii("node.lab.invalid.").unwrap(),
                    ))),
                    RecordType::A => Some(RData::A(A("192.0.2.7".parse().unwrap()))),
                    _ => None,
                };
                if let Some(data) = data {
                    response.add_answer(Record::from_rdata(
                        question.name.clone(),
                        if flag == 4 { 1 } else { 5 },
                        data,
                    ));
                }
            }
            server.send_to(&response.to_vec().unwrap(), peer).unwrap();
        }
    });
    let names = [
        "sip.lab.invalid",
        "_sip._udp.sip.lab.invalid",
        "node.lab.invalid",
    ];
    let mut client = UdpResolver::new(addr, &names, Duration::from_millis(500)).unwrap();
    let req = Request {
        host: "sip.lab.invalid".into(),
        scheme: Scheme::Sip,
        transport: None,
        port: None,
    };
    let first = dns::resolve(&mut client, &Policy, &req, &[Transport::Udp], 100, |_| 0).unwrap();
    assert_eq!(
        first.current(104).unwrap().address.to_string(),
        "192.0.2.7:5060"
    );
    assert_eq!(first.current(105), Err(Error::Expired));
    if let Some(sample) = std::env::var_os("KSIP_DNS_SAMPLE") {
        let output = std::process::Command::new(sample)
            .arg(addr.to_string())
            .output()
            .expect("run sample");
        assert!(
            output.status.success(),
            "sample failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("192.0.2.7:5060 over Udp"));
    }
    mode.store(4, Ordering::Relaxed);
    let refreshed =
        dns::resolve(&mut client, &Policy, &req, &[Transport::Udp], 105, |_| 0).unwrap();
    assert_eq!(refreshed.current(105).unwrap().expires_at, 106);
    mode.store(1, Ordering::Relaxed);
    assert!(matches!(
        client.naptr("sip.lab.invalid", Instant::now() + Duration::from_secs(1)),
        Err(Error::Unavailable)
    ));
    mode.store(2, Ordering::Relaxed);
    assert!(matches!(
        client.naptr("sip.lab.invalid", Instant::now() + Duration::from_secs(1)),
        Err(Error::DnsFailure)
    ));
    mode.store(3, Ordering::Relaxed);
    assert!(matches!(
        client.naptr("sip.lab.invalid", Instant::now() + Duration::from_secs(1)),
        Err(Error::DnsFailure)
    ));
    let before = queries.load(Ordering::Relaxed);
    assert!(matches!(
        client.addresses("other.lab.invalid", Instant::now() + Duration::from_secs(1)),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        queries.load(Ordering::Relaxed),
        before,
        "denied name sent a DNS query"
    );
    mode.store(5, Ordering::Relaxed);
    let start = Instant::now();
    let result = dns::resolve_with_deadline(
        &mut client,
        &Policy,
        &req,
        &[Transport::Udp],
        106,
        start + Duration::from_millis(100),
        |_| 0,
    );
    assert!(matches!(result, Err(Error::DeadlineExceeded)));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "resolution exceeded aggregate bound"
    );
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();
}
