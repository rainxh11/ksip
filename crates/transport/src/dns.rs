//! Bounded, policy-gated SIP next-hop selection. No network resolver is supplied.
//! DNS results remain untrusted; this module does not perform network sends or retries.
use std::net::{IpAddr, SocketAddr};

const MAX_RECORDS: usize = 64;
const MAX_QUERIES: usize = 64;
const MAX_ENDPOINTS: usize = 128;
const MAX_TTL: u32 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Sip,
    Sips,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub host: String,
    pub scheme: Scheme,
    pub transport: Option<Transport>,
    pub port: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Naptr {
    pub order: u16,
    pub preference: u16,
    pub flags: String,
    pub service: String,
    pub regexp: String,
    pub replacement: String,
    pub ttl_seconds: u32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
    pub ttl_seconds: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub ttl_seconds: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    Unauthorized,
    UnsupportedTransport,
    DnsFailure,
    LimitExceeded,
    Unavailable,
    Expired,
    InvalidRandom,
    TimeOverflow,
}

/// Backend returns an empty vector for a confirmed no-data response; failures are errors.
/// Implementations must independently bound wire packets, memory, retries and timeouts.
pub trait Backend {
    fn naptr(&mut self, name: &str) -> Result<Vec<Naptr>, Error>;
    fn srv(&mut self, name: &str) -> Result<Vec<Srv>, Error>;
    fn addresses(&mut self, name: &str) -> Result<Vec<Address>, Error>;
}
/// Called before every DNS query and before each IP can become a next hop.
pub trait Authorization {
    fn host_allowed(&self, canonical_name: &str) -> bool;
    fn ip_allowed(&self, host: &str, ip: IpAddr) -> bool;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHop {
    pub address: SocketAddr,
    pub transport: Transport,
    pub target_host: String,
    /// Original authorized target for TLS verification; do not substitute the resolved IP.
    pub tls_name: String,
    pub service_name: Option<String>,
    pub expires_at: u64,
}
/// Ordered candidates. Advancing never transmits or authorizes replay.
pub struct Plan {
    candidates: Vec<NextHop>,
    index: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Transport,
    TimeoutWithoutResponse,
    Status503,
    Other,
}
impl Plan {
    pub fn current(&self, now: u64) -> Result<&NextHop, Error> {
        let candidate = self.candidates.get(self.index).ok_or(Error::Unavailable)?;
        if now >= candidate.expires_at {
            return Err(Error::Expired);
        }
        Ok(candidate)
    }
    /// Caller must separately decide whether a retry is safe after effects.
    pub fn advance(&mut self, failure: Failure) -> Result<(), Error> {
        if failure == Failure::Other {
            return Err(Error::Unavailable);
        }
        self.index = self.index.saturating_add(1);
        if self.index >= self.candidates.len() {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    pub fn candidates(&self) -> &[NextHop] {
        &self.candidates
    }
}
fn canonical(name: &str, service: bool) -> Result<String, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err(Error::InvalidInput);
    }
    let normalized = name.to_ascii_lowercase();
    for (i, label) in normalized.split('.').enumerate() {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidInput);
        }
        let label = if service && i < 2 {
            label.strip_prefix('_').ok_or(Error::InvalidInput)?
        } else {
            label
        };
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok(normalized)
}
fn lifetime(now: u64, ttl: u32) -> Result<u64, Error> {
    if ttl == 0 {
        return Err(Error::Expired);
    }
    now.checked_add(u64::from(ttl.min(MAX_TTL)))
        .ok_or(Error::TimeOverflow)
}
fn authorized(policy: &impl Authorization, name: &str) -> Result<(), Error> {
    if policy.host_allowed(name) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
fn query<T>(
    counter: &mut usize,
    name: &str,
    policy: &impl Authorization,
    f: impl FnOnce(&str) -> Result<Vec<T>, Error>,
) -> Result<Vec<T>, Error> {
    authorized(policy, name)?;
    *counter += 1;
    if *counter > MAX_QUERIES {
        return Err(Error::LimitExceeded);
    }
    let result = f(name)?;
    if result.len() > MAX_RECORDS {
        return Err(Error::LimitExceeded);
    }
    Ok(result)
}
fn service_name(host: &str, transport: Transport) -> String {
    let prefix = match transport {
        Transport::Udp => "_sip._udp.",
        Transport::Tcp => "_sip._tcp.",
        Transport::Tls => "_sips._tcp.",
    };
    format!("{prefix}{host}")
}
fn default_port(transport: Transport) -> u16 {
    if transport == Transport::Tls {
        5061
    } else {
        5060
    }
}
fn service_transport(service: &str) -> Option<Transport> {
    if service.eq_ignore_ascii_case("SIP+D2U") {
        Some(Transport::Udp)
    } else if service.eq_ignore_ascii_case("SIP+D2T") {
        Some(Transport::Tcp)
    } else if service.eq_ignore_ascii_case("SIPS+D2T") {
        Some(Transport::Tls)
    } else {
        None
    }
}
struct AddressTarget<'a> {
    host: &'a str,
    tls_name: &'a str,
    service: Option<&'a str>,
    port: u16,
    transport: Transport,
    deadline: u64,
}
fn append_addresses<B: Backend>(
    backend: &mut B,
    policy: &impl Authorization,
    count: &mut usize,
    target: AddressTarget<'_>,
    now: u64,
    out: &mut Vec<NextHop>,
) -> Result<(), Error> {
    let records = query(count, target.host, policy, |name| backend.addresses(name))?;
    for record in records {
        if record.ip.is_unspecified()
            || record.ip.is_multicast()
            || matches!(record.ip, IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(record.ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
            || !policy.ip_allowed(target.host, record.ip)
        {
            return Err(Error::Unauthorized);
        }
        let expires_at = target.deadline.min(lifetime(now, record.ttl_seconds)?);
        if out.len() == MAX_ENDPOINTS {
            return Err(Error::LimitExceeded);
        }
        out.push(NextHop {
            address: SocketAddr::new(record.ip, target.port),
            transport: target.transport,
            target_host: target.host.to_owned(),
            tls_name: target.tls_name.to_owned(),
            service_name: target.service.map(str::to_owned),
            expires_at,
        });
    }
    Ok(())
}
fn ordered_srv(mut input: Vec<Srv>, pick: &mut impl FnMut(u32) -> u32) -> Result<Vec<Srv>, Error> {
    let mut result = Vec::with_capacity(input.len());
    while !input.is_empty() {
        let priority = input
            .iter()
            .map(|r| r.priority)
            .min()
            .ok_or(Error::Unavailable)?;
        let mut group: Vec<Srv> = input.extract_if(.., |r| r.priority == priority).collect();
        while !group.is_empty() {
            group.sort_by_key(|r| r.weight != 0);
            let sum: u32 = group.iter().map(|r| u32::from(r.weight)).sum();
            let selected = pick(sum);
            if selected > sum {
                return Err(Error::InvalidRandom);
            }
            let mut cumulative = 0;
            let index = group
                .iter()
                .position(|record| {
                    cumulative += u32::from(record.weight);
                    cumulative >= selected
                })
                .ok_or(Error::InvalidRandom)?;
            result.push(group.remove(index));
        }
    }
    Ok(result)
}
/// Resolve one authorized hostname to an ordered, expiring candidate set.
/// `pick` must return a uniformly random integer in the inclusive range 0..=upper.
pub fn resolve<B: Backend>(
    backend: &mut B,
    policy: &impl Authorization,
    request: &Request,
    allowed: &[Transport],
    now: u64,
    mut pick: impl FnMut(u32) -> u32,
) -> Result<Plan, Error> {
    if request.host.parse::<IpAddr>().is_ok() {
        return Err(Error::InvalidInput);
    }
    let host = canonical(&request.host, false)?;
    if host.parse::<IpAddr>().is_ok() {
        return Err(Error::InvalidInput);
    }
    authorized(policy, &host)?;
    if request.port == Some(0) || allowed.is_empty() || allowed.len() > 3 {
        return Err(Error::InvalidInput);
    }
    if request.scheme == Scheme::Sips && request.transport.is_some_and(|t| t != Transport::Tls) {
        return Err(Error::UnsupportedTransport);
    }
    if request.transport.is_some_and(|t| !allowed.contains(&t)) {
        return Err(Error::UnsupportedTransport);
    }
    if request.scheme == Scheme::Sips && !allowed.contains(&Transport::Tls) {
        return Err(Error::UnsupportedTransport);
    }
    let mut counter = 0;
    let mut out = Vec::new();
    let default = if request.scheme == Scheme::Sips {
        Transport::Tls
    } else if allowed.contains(&Transport::Udp) {
        Transport::Udp
    } else if allowed.contains(&Transport::Tcp) {
        Transport::Tcp
    } else {
        Transport::Tls
    };
    if let Some(port) = request.port {
        let transport = request.transport.unwrap_or(default);
        append_addresses(
            backend,
            policy,
            &mut counter,
            AddressTarget {
                host: &host,
                tls_name: &host,
                service: None,
                port,
                transport,
                deadline: u64::MAX,
            },
            now,
            &mut out,
        )?;
    } else {
        let mut selection: Option<(String, Transport, u64, Vec<Srv>)> = None;
        if let Some(transport) = request.transport {
            let name = service_name(&host, transport);
            let records = query(&mut counter, &name, policy, |name| backend.srv(name))?;
            if !records.is_empty() {
                selection = Some((name, transport, u64::MAX, records));
            }
        } else {
            let mut records = query(&mut counter, &host, policy, |name| backend.naptr(name))?;
            if !records.is_empty() {
                records.sort_by_key(|r| (r.order, r.preference));
                let selected = records
                    .into_iter()
                    .find_map(|r| {
                        let transport = service_transport(&r.service)?;
                        if !r.flags.eq_ignore_ascii_case("s")
                            || !r.regexp.is_empty()
                            || !allowed.contains(&transport)
                            || (request.scheme == Scheme::Sips && transport != Transport::Tls)
                        {
                            return None;
                        }
                        Some((r, transport))
                    })
                    .ok_or(Error::UnsupportedTransport)?;
                let name = canonical(&selected.0.replacement, true)?;
                let deadline = lifetime(now, selected.0.ttl_seconds)?;
                let srv = query(&mut counter, &name, policy, |name| backend.srv(name))?;
                if srv.is_empty() {
                    return Err(Error::Unavailable);
                }
                selection = Some((name, selected.1, deadline, srv));
            } else {
                for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
                    if !allowed.contains(&transport)
                        || (request.scheme == Scheme::Sips && transport != Transport::Tls)
                    {
                        continue;
                    }
                    let name = service_name(&host, transport);
                    let srv = query(&mut counter, &name, policy, |name| backend.srv(name))?;
                    if !srv.is_empty() {
                        selection = Some((name, transport, u64::MAX, srv));
                        break;
                    }
                }
            }
        }
        if let Some((service, transport, deadline, srv)) = selection {
            if srv.iter().any(|r| r.target == ".") {
                return Err(Error::Unavailable);
            }
            for record in ordered_srv(srv, &mut pick)? {
                if record.port == 0 {
                    return Err(Error::InvalidInput);
                }
                let target = canonical(&record.target, false)?;
                let expires_at = deadline.min(lifetime(now, record.ttl_seconds)?);
                append_addresses(
                    backend,
                    policy,
                    &mut counter,
                    AddressTarget {
                        host: &target,
                        tls_name: &host,
                        service: Some(&service),
                        port: record.port,
                        transport,
                        deadline: expires_at,
                    },
                    now,
                    &mut out,
                )?;
            }
        } else {
            let transport = request.transport.unwrap_or(default);
            append_addresses(
                backend,
                policy,
                &mut counter,
                AddressTarget {
                    host: &host,
                    tls_name: &host,
                    service: None,
                    port: default_port(transport),
                    transport,
                    deadline: u64::MAX,
                },
                now,
                &mut out,
            )?;
        }
    }
    if out.is_empty() {
        return Err(Error::Unavailable);
    }
    Ok(Plan {
        candidates: out,
        index: 0,
    })
}

/// Explicit UDP DNS backend. It never reads system DNS configuration or follows aliases.
#[cfg(feature = "dns-hickory")]
pub mod wire {
    use super::{Address, Backend, Error, Naptr, Srv, canonical};
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{DNSClass, Name, RData, Record, RecordType},
    };
    use std::{
        collections::BTreeSet,
        fs::File,
        io::Read,
        net::{IpAddr, SocketAddr, UdpSocket},
        time::Duration,
    };

    const MAX_PACKET: usize = 4096;
    /// One connected socket and an explicit exact query-name allowlist.
    pub struct UdpResolver {
        socket: UdpSocket,
        allowed_names: BTreeSet<String>,
    }
    impl UdpResolver {
        pub fn new(
            nameserver: SocketAddr,
            allowed_names: &[&str],
            timeout: Duration,
        ) -> Result<Self, Error> {
            if nameserver.port() == 0
                || nameserver.ip().is_unspecified()
                || nameserver.ip().is_multicast()
                || matches!(nameserver.ip(), IpAddr::V4(ip) if ip.is_broadcast())
                || timeout.is_zero()
                || timeout > Duration::from_secs(5)
                || allowed_names.is_empty()
                || allowed_names.len() > 128
            {
                return Err(Error::InvalidInput);
            }
            let mut names = BTreeSet::new();
            for name in allowed_names {
                let service = name.starts_with('_');
                if !names.insert(canonical(name, service)?) {
                    return Err(Error::InvalidInput);
                }
            }
            let bind = if nameserver.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).map_err(|_| Error::DnsFailure)?;
            socket.connect(nameserver).map_err(|_| Error::DnsFailure)?;
            socket
                .set_read_timeout(Some(timeout))
                .map_err(|_| Error::DnsFailure)?;
            socket
                .set_write_timeout(Some(timeout))
                .map_err(|_| Error::DnsFailure)?;
            Ok(Self {
                socket,
                allowed_names: names,
            })
        }
        fn query(&mut self, host: &str, record_type: RecordType) -> Result<Vec<Record>, Error> {
            let host = canonical(host, host.starts_with('_'))?;
            if !self.allowed_names.contains(&host) {
                return Err(Error::Unauthorized);
            }
            let name = Name::from_ascii(format!("{host}.")).map_err(|_| Error::InvalidInput)?;
            let mut random = [0u8; 2];
            #[cfg(target_os = "linux")]
            File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut random))
                .map_err(|_| Error::DnsFailure)?;
            #[cfg(not(target_os = "linux"))]
            return Err(Error::DnsFailure);
            let id = u16::from_ne_bytes(random);
            let question = Query::query(name.clone(), record_type);
            let mut request = Message::new(id, MessageType::Query, OpCode::Query);
            request.metadata.recursion_desired = false;
            request.add_query(question.clone());
            let packet = request.to_vec().map_err(|_| Error::DnsFailure)?;
            self.socket.send(&packet).map_err(|_| Error::DnsFailure)?;
            let mut buffer = [0u8; MAX_PACKET + 1];
            let count = self
                .socket
                .recv(&mut buffer)
                .map_err(|_| Error::DnsFailure)?;
            if count > MAX_PACKET {
                return Err(Error::LimitExceeded);
            }
            let response = Message::from_vec(&buffer[..count]).map_err(|_| Error::DnsFailure)?;
            if response.metadata.id != id
                || response.metadata.message_type != MessageType::Response
                || response.metadata.op_code != OpCode::Query
                || response.metadata.truncation
                || response.queries.len() != 1
                || response.queries[0] != question
                || response.answers.len() > super::MAX_RECORDS
            {
                return Err(Error::DnsFailure);
            }
            if response.metadata.response_code == ResponseCode::NXDomain {
                return Err(Error::Unavailable);
            }
            if response.metadata.response_code != ResponseCode::NoError {
                return Err(Error::DnsFailure);
            }
            if response
                .answers
                .iter()
                .chain(response.authorities.iter())
                .chain(response.additionals.iter())
                .any(|r| matches!(r.data, RData::CNAME(_)))
            {
                return Err(Error::DnsFailure);
            }
            if response.answers.iter().any(|r| {
                r.name != name || r.dns_class != DNSClass::IN || r.data.record_type() != record_type
            }) {
                return Err(Error::DnsFailure);
            }
            Ok(response.answers)
        }
    }
    impl Backend for UdpResolver {
        fn naptr(&mut self, name: &str) -> Result<Vec<Naptr>, Error> {
            self.query(name, RecordType::NAPTR)?
                .into_iter()
                .map(|r| {
                    let RData::NAPTR(v) = r.data else {
                        return Err(Error::DnsFailure);
                    };
                    Ok(Naptr {
                        order: v.order,
                        preference: v.preference,
                        flags: String::from_utf8(v.flags.into()).map_err(|_| Error::DnsFailure)?,
                        service: String::from_utf8(v.services.into())
                            .map_err(|_| Error::DnsFailure)?,
                        regexp: String::from_utf8(v.regexp.into())
                            .map_err(|_| Error::DnsFailure)?,
                        replacement: v.replacement.to_utf8(),
                        ttl_seconds: r.ttl,
                    })
                })
                .collect()
        }
        fn srv(&mut self, name: &str) -> Result<Vec<Srv>, Error> {
            self.query(name, RecordType::SRV)?
                .into_iter()
                .map(|r| {
                    let RData::SRV(v) = r.data else {
                        return Err(Error::DnsFailure);
                    };
                    Ok(Srv {
                        priority: v.priority,
                        weight: v.weight,
                        port: v.port,
                        target: v.target.to_utf8(),
                        ttl_seconds: r.ttl,
                    })
                })
                .collect()
        }
        fn addresses(&mut self, name: &str) -> Result<Vec<Address>, Error> {
            let mut result = Vec::new();
            for ty in [RecordType::A, RecordType::AAAA] {
                for r in self.query(name, ty)? {
                    let ip = match r.data {
                        RData::A(v) => IpAddr::V4(v.0),
                        RData::AAAA(v) => IpAddr::V6(v.0),
                        _ => return Err(Error::DnsFailure),
                    };
                    result.push(Address {
                        ip,
                        ttl_seconds: r.ttl,
                    });
                    if result.len() > super::MAX_RECORDS {
                        return Err(Error::LimitExceeded);
                    }
                }
            }
            Ok(result)
        }
    }
}
