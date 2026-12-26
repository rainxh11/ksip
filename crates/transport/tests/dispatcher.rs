use ksip_transport::{
    dispatcher::{self, Health, Load, Member, Registry},
    dns::{Address, Backend, Error, Naptr, Srv},
    dns_pin::{self, StartupPin, StartupPinSpec},
    probes,
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
struct Fake {
    ip: IpAddr,
    port: u16,
}
impl Backend for Fake {
    fn naptr(&mut self, _: &str, _: Instant) -> Result<Vec<Naptr>, Error> {
        unreachable!()
    }
    fn srv(&mut self, _: &str, _: Instant) -> Result<Vec<Srv>, Error> {
        Ok(vec![Srv {
            priority: 0,
            weight: 0,
            port: self.port,
            target: "node.lab.invalid".into(),
            ttl_seconds: 30,
        }])
    }
    fn addresses(&mut self, _: &str, _: Instant) -> Result<Vec<Address>, Error> {
        Ok(vec![Address {
            ip: self.ip,
            ttl_seconds: 30,
        }])
    }
}
fn pin(target: SocketAddr) -> StartupPin {
    let spec = StartupPinSpec {
        nameserver: "172.29.93.53:5353".parse().unwrap(),
        owner: "pool.lab.invalid".into(),
        target: "node.lab.invalid".into(),
        expected: target,
    };
    dns_pin::resolve_with_backend(
        &spec,
        &mut Fake {
            ip: target.ip(),
            port: target.port(),
        },
        100,
        Instant::now() + Duration::from_secs(1),
    )
    .unwrap()
}
#[test]
fn revisions_health_drain_and_load() {
    let pin = pin("172.29.93.11:5060".parse().unwrap());
    let mut r = Registry::new(vec![Member::new("a".into(), 1, pin).unwrap()], 2, 2).unwrap();
    assert!(r.reserve("a", 1, 100, Load::Branch).is_err());
    r.record_probe("a", 1, 100_000, Some(4)).unwrap();
    assert_eq!(r.snapshot().members[0].health, Health::Unknown);
    r.record_probe("a", 2, 100_001, Some(4)).unwrap();
    let s = r.snapshot();
    assert!(dispatcher::least_loaded(&s, 100).is_some());
    let t = r.reserve("a", s.revision, 100, Load::Branch).unwrap();
    assert!(r.reserve("a", s.revision, 100, Load::Branch).is_err());
    assert_eq!(r.snapshot().members[0].branches, 1);
    r.release(t).unwrap();
    assert!(r.release(t).is_err());
    r.drain("a", true).unwrap();
    assert!(dispatcher::least_loaded(&r.snapshot(), 100).is_none());
    r.drain("a", false).unwrap();
    let rev = r.snapshot().revision;
    r.record_probe("a", rev, 100_002, None).unwrap();
    let rev = r.snapshot().revision;
    r.record_probe("a", rev, 100_003, None).unwrap();
    assert_eq!(r.snapshot().members[0].health, Health::Down);
    assert!(
        r.reserve("a", r.snapshot().revision, 130, Load::Dialog)
            .is_err()
    );
}
#[test]
fn real_udp_options_response_is_correlated() {
    let route = UdpSocket::bind("0.0.0.0:0").unwrap();
    route.connect("172.29.93.53:5353").unwrap();
    let ip = route.local_addr().unwrap().ip();
    let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    let pin = pin(address);
    let worker = std::thread::spawn(move || {
        let mut buf = [0; 8192];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        let text = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(text.starts_with("OPTIONS "));
        let header = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
        };
        let response = format!(
            "SIP/2.0 200 OK\r\nVia: {};received=172.29.93.99\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {}\r\nContent-Length: 0\r\n\r\n",
            header("Via: "),
            header("From: "),
            header("To: "),
            header("Call-ID: "),
            header("CSeq: ")
        );
        socket.send_to(response.as_bytes(), peer).unwrap();
    });
    assert!(probes::options(&pin, 100, Duration::from_secs(1)).is_ok());
    worker.join().unwrap();
    assert_eq!(
        probes::options(&pin, 130, Duration::from_secs(1)),
        Err(probes::Error::Expired)
    );
}

#[test]
fn scheduler_bounds_concurrency_and_reschedules() {
    let mut scheduler = probes::Scheduler::new(&["a".into(), "b".into()], 100, 1).unwrap();
    assert_eq!(scheduler.start_due(0).as_deref(), Some("a"));
    assert!(scheduler.start_due(0).is_none());
    assert!(scheduler.complete("a", 10, 100).is_err());
    scheduler.complete("a", 10, 5).unwrap();
    assert_eq!(scheduler.start_due(10).as_deref(), Some("b"));
    scheduler.complete("b", 10, 0).unwrap();
    assert!(scheduler.start_due(109).is_none());
    assert_eq!(scheduler.start_due(110).as_deref(), Some("b"));
}
#[test]
fn rejects_uncorrelated_wire_response() {
    let route = UdpSocket::bind("0.0.0.0:0").unwrap();
    route.connect("172.29.93.53:5353").unwrap();
    let socket = UdpSocket::bind(SocketAddr::new(route.local_addr().unwrap().ip(), 0)).unwrap();
    let pin = pin(socket.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let mut buf = [0; 8192];
        let (_, peer) = socket.recv_from(&mut buf).unwrap();
        socket.send_to(b"SIP/2.0 200 OK\r\nCall-ID: forged\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", peer).unwrap();
    });
    assert_eq!(
        probes::options(&pin, 100, Duration::from_secs(1)),
        Err(probes::Error::InvalidResponse)
    );
    worker.join().unwrap();
}
