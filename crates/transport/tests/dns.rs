use ksip_transport::dns::*;
use std::{collections::BTreeMap, net::IpAddr};
#[derive(Default)]
struct Fake {
    naptr: BTreeMap<String, Vec<Naptr>>,
    srv: BTreeMap<String, Vec<Srv>>,
    addresses: BTreeMap<String, Vec<Address>>,
    calls: Vec<String>,
    fail: bool,
}
impl Backend for Fake {
    fn naptr(&mut self, n: &str, _deadline: std::time::Instant) -> Result<Vec<Naptr>, Error> {
        self.calls.push(format!("N:{n}"));
        if self.fail {
            return Err(Error::DnsFailure);
        }
        Ok(self.naptr.get(n).cloned().unwrap_or_default())
    }
    fn srv(&mut self, n: &str, _deadline: std::time::Instant) -> Result<Vec<Srv>, Error> {
        self.calls.push(format!("S:{n}"));
        if self.fail {
            return Err(Error::DnsFailure);
        }
        Ok(self.srv.get(n).cloned().unwrap_or_default())
    }
    fn addresses(&mut self, n: &str, _deadline: std::time::Instant) -> Result<Vec<Address>, Error> {
        self.calls.push(format!("A:{n}"));
        if self.fail {
            return Err(Error::DnsFailure);
        }
        Ok(self.addresses.get(n).cloned().unwrap_or_default())
    }
}
struct Policy {
    blocked: Option<String>,
    deny_ip: bool,
}
impl Authorization for Policy {
    fn host_allowed(&self, name: &str) -> bool {
        !self.blocked.as_ref().is_some_and(|v| v == name)
    }
    fn ip_allowed(&self, _host: &str, _ip: IpAddr) -> bool {
        !self.deny_ip
    }
}
fn policy() -> Policy {
    Policy {
        blocked: None,
        deny_ip: false,
    }
}
fn request() -> Request {
    Request {
        host: "SIP.LAB.INVALID.".into(),
        scheme: Scheme::Sip,
        transport: None,
        port: None,
    }
}
fn a(ip: &str, ttl: u32) -> Address {
    Address {
        ip: ip.parse().unwrap(),
        ttl_seconds: ttl,
    }
}
fn srv(target: &str, priority: u16, weight: u16, ttl: u32) -> Srv {
    Srv {
        target: target.into(),
        priority,
        weight,
        port: 5060,
        ttl_seconds: ttl,
    }
}
fn naptr(service: &str, replacement: &str) -> Naptr {
    Naptr {
        order: 10,
        preference: 5,
        flags: "s".into(),
        service: service.into(),
        regexp: String::new(),
        replacement: replacement.into(),
        ttl_seconds: 50,
    }
}
#[test]
fn naptr_srv_weight_order_ttl_and_failure_advancement() {
    let mut b = Fake::default();
    b.naptr.insert(
        "sip.lab.invalid".into(),
        vec![naptr("SIP+D2U", "_sip._udp.sip.lab.invalid")],
    );
    b.srv.insert(
        "_sip._udp.sip.lab.invalid".into(),
        vec![
            srv("high.lab.invalid", 10, 10, 40),
            srv("b.lab.invalid", 1, 4, 30),
            srv("a.lab.invalid", 1, 0, 35),
        ],
    );
    for (name, ip) in [
        ("a.lab.invalid", "192.0.2.1"),
        ("b.lab.invalid", "192.0.2.2"),
        ("high.lab.invalid", "2001:db8::1"),
    ] {
        b.addresses.insert(name.into(), vec![a(ip, 20)]);
    }
    let mut plan = resolve(
        &mut b,
        &policy(),
        &request(),
        &[Transport::Udp, Transport::Tcp],
        100,
        |_| 0,
    )
    .unwrap();
    assert_eq!(
        plan.candidates()
            .iter()
            .map(|h| h.target_host.as_str())
            .collect::<Vec<_>>(),
        ["a.lab.invalid", "b.lab.invalid", "high.lab.invalid"]
    );
    assert_eq!(plan.current(119).unwrap().expires_at, 120);
    assert_eq!(plan.advance(Failure::Other), Err(Error::Unavailable));
    assert_eq!(plan.current(100).unwrap().target_host, "a.lab.invalid");
    plan.advance(Failure::Transport).unwrap();
    assert_eq!(plan.current(100).unwrap().target_host, "b.lab.invalid");
    assert_eq!(plan.current(120), Err(Error::Expired));
}
#[test]
fn explicit_port_bypasses_naptr_and_srv() {
    let mut b = Fake::default();
    b.addresses.insert(
        "sip.lab.invalid".into(),
        vec![a("192.0.2.10", 10), a("2001:db8::10", 20)],
    );
    let req = Request {
        port: Some(5090),
        transport: Some(Transport::Tcp),
        ..request()
    };
    let p = resolve(&mut b, &policy(), &req, &[Transport::Tcp], 1, |_| 0).unwrap();
    assert_eq!(p.candidates().len(), 2);
    assert_eq!(p.current(1).unwrap().address.port(), 5090);
    assert_eq!(b.calls, ["A:sip.lab.invalid"]);
}
#[test]
fn sips_never_downgrades_and_keeps_tls_names() {
    let mut b = Fake::default();
    b.naptr.insert(
        "sip.lab.invalid".into(),
        vec![
            naptr("SIP+D2U", "_sip._udp.sip.lab.invalid"),
            naptr("SIPS+D2T", "_sips._tcp.sip.lab.invalid"),
        ],
    );
    b.srv.insert(
        "_sips._tcp.sip.lab.invalid".into(),
        vec![srv("a.lab.invalid", 0, 1, 10)],
    );
    b.addresses
        .insert("a.lab.invalid".into(), vec![a("192.0.2.1", 10)]);
    let req = Request {
        scheme: Scheme::Sips,
        ..request()
    };
    let p = resolve(
        &mut b,
        &policy(),
        &req,
        &[Transport::Udp, Transport::Tls],
        0,
        |_| 1,
    )
    .unwrap();
    let h = p.current(0).unwrap();
    assert_eq!(h.transport, Transport::Tls);
    assert_eq!(h.tls_name, "sip.lab.invalid");
    assert_eq!(
        h.service_name.as_deref(),
        Some("_sips._tcp.sip.lab.invalid")
    );
    let invalid = Request {
        transport: Some(Transport::Udp),
        ..req
    };
    assert!(matches!(
        resolve(
            &mut b,
            &policy(),
            &invalid,
            &[Transport::Udp, Transport::Tls],
            0,
            |_| 0
        ),
        Err(Error::UnsupportedTransport)
    ));
}
#[test]
fn nodata_fallback_and_unavailable_are_distinct() {
    let mut b = Fake::default();
    b.addresses
        .insert("sip.lab.invalid".into(), vec![a("192.0.2.10", 10)]);
    let p = resolve(&mut b, &policy(), &request(), &[Transport::Udp], 0, |_| 0).unwrap();
    assert_eq!(p.current(0).unwrap().address.port(), 5060);
    assert_eq!(
        b.calls,
        [
            "N:sip.lab.invalid",
            "S:_sip._udp.sip.lab.invalid",
            "A:sip.lab.invalid"
        ]
    );
    b.fail = true;
    assert!(matches!(
        resolve(&mut b, &policy(), &request(), &[Transport::Udp], 0, |_| 0),
        Err(Error::DnsFailure)
    ));
    b.fail = false;
    b.srv
        .insert("_sip._udp.sip.lab.invalid".into(), vec![srv(".", 0, 0, 10)]);
    assert!(matches!(
        resolve(&mut b, &policy(), &request(), &[Transport::Udp], 0, |_| 0),
        Err(Error::Unavailable)
    ));
}
#[test]
fn authorization_and_untrusted_answers_fail_closed() {
    let mut b = Fake::default();
    b.addresses
        .insert("sip.lab.invalid".into(), vec![a("192.0.2.10", 10)]);
    let req = Request {
        port: Some(5060),
        ..request()
    };
    let deny = Policy {
        blocked: Some("sip.lab.invalid".into()),
        deny_ip: false,
    };
    assert!(matches!(
        resolve(&mut b, &deny, &req, &[Transport::Udp], 0, |_| 0),
        Err(Error::Unauthorized)
    ));
    assert!(b.calls.is_empty());
    let deny = Policy {
        blocked: None,
        deny_ip: true,
    };
    assert!(matches!(
        resolve(&mut b, &deny, &req, &[Transport::Udp], 0, |_| 0),
        Err(Error::Unauthorized)
    ));
    b.addresses
        .insert("sip.lab.invalid".into(), vec![a("192.0.2.10", 0)]);
    assert!(matches!(
        resolve(&mut b, &policy(), &req, &[Transport::Udp], 0, |_| 0),
        Err(Error::Expired)
    ));
    b.addresses
        .insert("sip.lab.invalid".into(), vec![a("192.0.2.10", 10); 65]);
    assert!(matches!(
        resolve(&mut b, &policy(), &req, &[Transport::Udp], 0, |_| 0),
        Err(Error::LimitExceeded)
    ));
    let invalid = Request {
        host: "127.0.0.1".into(),
        ..req
    };
    assert!(matches!(
        resolve(&mut b, &policy(), &invalid, &[Transport::Udp], 0, |_| 0),
        Err(Error::InvalidInput)
    ));
}
#[test]
fn invalid_rng_and_denied_srv_target() {
    let mut b = Fake::default();
    b.srv.insert(
        "_sip._udp.sip.lab.invalid".into(),
        vec![srv("a.lab.invalid", 0, 2, 10)],
    );
    let req = Request {
        transport: Some(Transport::Udp),
        ..request()
    };
    assert!(matches!(
        resolve(&mut b, &policy(), &req, &[Transport::Udp], 0, |_| 3),
        Err(Error::InvalidRandom)
    ));
    let p = Policy {
        blocked: Some("a.lab.invalid".into()),
        deny_ip: false,
    };
    assert!(matches!(
        resolve(&mut b, &p, &req, &[Transport::Udp], 0, |_| 1),
        Err(Error::Unauthorized)
    ));
}

#[test]
fn expired_deadline_prevents_any_query() {
    let mut backend = Fake::default();
    let expired = std::time::Instant::now();
    assert!(matches!(
        resolve_with_deadline(
            &mut backend,
            &policy(),
            &request(),
            &[Transport::Udp],
            0,
            expired,
            |_| 0
        ),
        Err(Error::DeadlineExceeded)
    ));
    assert!(backend.calls.is_empty());
}
