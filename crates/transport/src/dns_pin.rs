//! Strict startup-only DNS pin for one fixed UDP proxy upstream.
use crate::dns::{self, Authorization, Backend, Error, Request, Scheme, Transport};
use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

/// Immutable operator grant; only the exact SRV owner, target and endpoint may be used.
#[derive(Debug, Clone)]
pub struct StartupPinSpec {
    pub nameserver: SocketAddr,
    pub owner: String,
    pub target: String,
    pub expected: SocketAddr,
}
/// A single authorized endpoint with an absolute monotonic expiry in caller seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupPin {
    address: SocketAddr,
    pub expires_at: u64,
}
impl StartupPin {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn current(&self, now: u64) -> Result<SocketAddr, Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        Ok(self.address)
    }
}
fn private_endpoint(address: SocketAddr) -> bool {
    matches!(address.ip(), IpAddr::V4(ip) if ip.is_private() && !matches!(ip.octets()[3], 0 | 255))
        && address.port() != 0
}
fn valid_host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 243
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric()
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        })
}
impl StartupPinSpec {
    fn validate(&self) -> Result<(), Error> {
        if !private_endpoint(self.nameserver)
            || !private_endpoint(self.expected)
            || self.nameserver == self.expected
            || !valid_host(&self.owner)
            || !valid_host(&self.target)
            || self.owner == self.target
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}
struct Grants<'a> {
    spec: &'a StartupPinSpec,
    service: String,
}
impl Authorization for Grants<'_> {
    fn host_allowed(&self, host: &str) -> bool {
        host == self.spec.owner || host == self.service || host == self.spec.target
    }
    fn ip_allowed(&self, host: &str, ip: IpAddr) -> bool {
        host == self.spec.target && ip == self.spec.expected.ip()
    }
}
/// Resolve via an explicit backend while enforcing the same strict pin.
/// Backends must honor the aggregate deadline; use `resolve_startup_pin` for bounded wire I/O.
pub fn resolve_with_backend<B: Backend>(
    spec: &StartupPinSpec,
    backend: &mut B,
    now: u64,
    deadline: Instant,
) -> Result<StartupPin, Error> {
    spec.validate()?;
    let grants = Grants {
        spec,
        service: format!("_sip._udp.{}", spec.owner),
    };
    let request = Request {
        host: spec.owner.clone(),
        scheme: Scheme::Sip,
        transport: Some(Transport::Udp),
        port: None,
    };
    let plan = dns::resolve_with_deadline(
        backend,
        &grants,
        &request,
        &[Transport::Udp],
        now,
        deadline,
        |_| 0,
    )?;
    let candidates = plan.candidates();
    if candidates.len() != 1 {
        return Err(Error::Unauthorized);
    }
    let selected = plan.current(now)?;
    if selected.address != spec.expected
        || selected.target_host != spec.target
        || selected.transport != Transport::Udp
        || selected.service_name.as_deref() != Some(grants.service.as_str())
    {
        return Err(Error::Unauthorized);
    }
    Ok(StartupPin {
        address: selected.address,
        expires_at: selected.expires_at,
    })
}
/// Query only the explicitly granted private nameserver over UDP; no system resolver or fallback.
#[cfg(feature = "dns-hickory")]
pub fn resolve_startup_pin(
    spec: &StartupPinSpec,
    now: u64,
    deadline: Instant,
) -> Result<StartupPin, Error> {
    spec.validate()?;
    let service = format!("_sip._udp.{}", spec.owner);
    let names = [spec.owner.as_str(), service.as_str(), spec.target.as_str()];
    let mut backend = dns::wire::UdpResolver::new(
        spec.nameserver,
        &names,
        std::time::Duration::from_millis(500),
    )?;
    resolve_with_backend(spec, &mut backend, now, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Address, Naptr, Srv};
    use std::time::Duration;

    struct Fake {
        srv: Vec<Srv>,
        addresses: Vec<Address>,
        names: Vec<String>,
    }
    impl Backend for Fake {
        fn naptr(&mut self, _: &str, _: Instant) -> Result<Vec<Naptr>, Error> {
            panic!("explicit UDP must not query NAPTR")
        }
        fn srv(&mut self, name: &str, _: Instant) -> Result<Vec<Srv>, Error> {
            self.names.push(name.into());
            Ok(self.srv.clone())
        }
        fn addresses(&mut self, name: &str, _: Instant) -> Result<Vec<Address>, Error> {
            self.names.push(name.into());
            Ok(self.addresses.clone())
        }
    }
    fn spec() -> StartupPinSpec {
        StartupPinSpec {
            nameserver: "172.29.93.53:5353".parse().unwrap(),
            owner: "asterisk-a.invalid".into(),
            target: "node.lab.invalid".into(),
            expected: "172.29.93.11:5060".parse().unwrap(),
        }
    }
    fn fake() -> Fake {
        Fake {
            srv: vec![Srv {
                priority: 0,
                weight: 0,
                port: 5060,
                target: "node.lab.invalid".into(),
                ttl_seconds: 8,
            }],
            addresses: vec![Address {
                ip: "172.29.93.11".parse().unwrap(),
                ttl_seconds: 5,
            }],
            names: vec![],
        }
    }
    fn run(spec: &StartupPinSpec, backend: &mut Fake) -> Result<StartupPin, Error> {
        resolve_with_backend(spec, backend, 100, Instant::now() + Duration::from_secs(1))
    }
    #[test]
    fn pins_exact_single_udp_candidate_until_earliest_ttl() {
        let mut backend = fake();
        let pin = run(&spec(), &mut backend).unwrap();
        assert_eq!(pin.current(104).unwrap(), spec().expected);
        assert_eq!(pin.expires_at, 105);
        assert_eq!(pin.current(105), Err(Error::Expired));
        assert_eq!(
            backend.names,
            ["_sip._udp.asterisk-a.invalid", "node.lab.invalid"]
        );
    }
    #[test]
    fn rejects_untrusted_targets_addresses_ports_and_alternatives() {
        let mut backend = fake();
        backend.srv[0].target = "other.lab.invalid".into();
        assert_eq!(run(&spec(), &mut backend), Err(Error::Unauthorized));
        let mut backend = fake();
        backend.addresses[0].ip = "172.29.93.12".parse().unwrap();
        assert_eq!(run(&spec(), &mut backend), Err(Error::Unauthorized));
        let mut backend = fake();
        backend.srv[0].port = 5061;
        assert_eq!(run(&spec(), &mut backend), Err(Error::Unauthorized));
        let mut backend = fake();
        backend.srv.push(backend.srv[0].clone());
        assert_eq!(run(&spec(), &mut backend), Err(Error::Unauthorized));
        let mut backend = fake();
        backend.srv.clear();
        assert_eq!(run(&spec(), &mut backend), Err(Error::Unauthorized));
    }
    #[test]
    fn rejects_public_nameservers_bad_names_and_expired_deadlines() {
        for address in ["8.8.8.8:53", "127.0.0.1:53", "172.29.93.53:0", "[::1]:53"] {
            let mut invalid = spec();
            invalid.nameserver = address.parse().unwrap();
            assert_eq!(run(&invalid, &mut fake()), Err(Error::InvalidInput));
        }
        for name in ["AST.invalid", "127.0.0.1", "../node", "node.lab.invalid."] {
            let mut invalid = spec();
            invalid.target = name.into();
            assert_eq!(run(&invalid, &mut fake()), Err(Error::InvalidInput));
        }
        let mut invalid = spec();
        invalid.target = invalid.owner.clone();
        assert_eq!(run(&invalid, &mut fake()), Err(Error::InvalidInput));
        assert_eq!(
            resolve_with_backend(&spec(), &mut fake(), 100, Instant::now()),
            Err(Error::DeadlineExceeded)
        );
        let mut backend = fake();
        backend.addresses[0].ttl_seconds = 0;
        assert_eq!(run(&spec(), &mut backend), Err(Error::Expired));
    }
}
