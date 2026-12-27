use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde::Deserialize;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{io::Read, net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub hep: Option<Hep>,
    pub otel: Option<Otel>,
    pub metrics: Option<SocketAddr>,
    pub operator_dir: Option<PathBuf>,
    pub correlation_key_file: Option<PathBuf>,
}
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Otel {
    pub destination: SocketAddr,
    pub node_id: String,
    #[serde(default = "capacity")]
    pub capacity: usize,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Carrier {
    Tcp,
    Udp,
    Tls,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hep {
    pub destination: SocketAddr,
    pub transport: Carrier,
    pub capture_id: u32,
    pub ca_file: Option<PathBuf>,
    pub server_name: Option<String>,
    #[serde(default = "all")]
    pub sample_basis_points: u16,
    #[serde(default = "yes")]
    pub ingress: bool,
    #[serde(default = "yes")]
    pub egress: bool,
    #[serde(default)]
    pub exclude_methods: Vec<String>,
    #[serde(default = "capacity")]
    pub queue_capacity: usize,
    #[serde(default = "budget")]
    pub queue_max_bytes: usize,
    #[serde(default = "age")]
    pub max_queue_age_ms: u64,
    #[serde(default = "udp")]
    pub udp_max_datagram_bytes: usize,
    #[serde(default = "timeout")]
    pub timeout_ms: u64,
}
fn all() -> u16 {
    10000
}
fn yes() -> bool {
    true
}
fn capacity() -> usize {
    4096
}
fn budget() -> usize {
    8 << 20
}
fn age() -> u64 {
    5000
}
fn udp() -> usize {
    1200
}
fn timeout() -> u64 {
    250
}

pub type Trust = (Arc<ClientConfig>, ServerName<'static>);
pub fn private(addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() != 0
        && (ip.is_loopback()
            || match ip {
                std::net::IpAddr::V4(v) => v.is_private() && !v.is_broadcast(),
                std::net::IpAddr::V6(v) => v.is_unique_local(),
            })
}
fn open(path: &std::path::Path, flags: i32) -> Result<std::fs::File, &'static str> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | flags)
        .open(path)
        .map_err(|_| "cannot open observation file")?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err("expected regular observation file");
    }
    Ok(f)
}
pub fn correlation_key(path: &std::path::Path) -> Result<[u8; 32], &'static str> {
    let mut file = open(path, libc::O_NOFOLLOW)?;
    let meta = file.metadata().map_err(|_| "cannot inspect key")?;
    if !path.is_absolute()
        || meta.mode() & 0o077 != 0
        || meta.len() != 32
        || !std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == meta.uid())
    {
        return Err("expected private 32-byte observation key");
    }
    let mut key = [0; 32];
    file.read_exact(&mut key)
        .map_err(|_| "cannot read observation key")?;
    Ok(key)
}
pub fn read(path: &std::path::Path) -> Result<String, &'static str> {
    let mut s = String::new();
    let f = open(path, 0)?;
    f.take(65537)
        .read_to_string(&mut s)
        .map_err(|_| "invalid observation file")?;
    if s.len() > 65536 {
        return Err("observation file too large");
    }
    Ok(s)
}
impl Settings {
    pub fn parse(text: &str) -> Result<(Self, Option<Trust>), &'static str> {
        let config: Self = toml::from_str(text).map_err(|_| "invalid observation TOML")?;
        if config.metrics.is_some_and(|m| !private(m)) {
            return Err("unsafe metrics address");
        }
        if config.otel.as_ref().is_some_and(|o| {
            !private(o.destination)
                || o.node_id.is_empty()
                || o.node_id.len() > 64
                || !o
                    .node_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !(1..=16384).contains(&o.capacity)
        }) {
            return Err("invalid OTLP settings");
        }
        let Some(h) = &config.hep else {
            return Ok((config, None));
        };
        if !private(h.destination)
            || h.capture_id == 0
            || h.sample_basis_points > 10000
            || !(1..=65536).contains(&h.queue_capacity)
            || !(2048..=67108864).contains(&h.queue_max_bytes)
            || !(1..=30000).contains(&h.max_queue_age_ms)
            || !(256..=65507).contains(&h.udp_max_datagram_bytes)
            || !(10..=1000).contains(&h.timeout_ms)
            || (!h.ingress && !h.egress)
            || h.exclude_methods.len() > 32
            || h.exclude_methods
                .iter()
                .any(|s| s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err("invalid HEP settings");
        }
        let trust = match (h.transport, &h.ca_file, &h.server_name) {
            (Carrier::Tls, Some(file), Some(name)) => {
                let name =
                    ServerName::try_from(name.clone()).map_err(|_| "invalid HEP TLS name")?;
                let pem = read(file)?;
                let mut roots = RootCertStore::empty();
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    roots
                        .add(cert.map_err(|_| "invalid HEP CA")?)
                        .map_err(|_| "invalid HEP CA")?;
                }
                if roots.is_empty() {
                    return Err("missing HEP CA");
                }
                // Same pinned ring provider as the SIP transport.
                #[allow(deprecated)]
                let config = ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|_| "HEP TLS unavailable")?
                .with_root_certificates(roots)
                .with_no_client_auth();
                Some((Arc::new(config), name))
            }
            (Carrier::Tcp | Carrier::Udp, None, None) => None,
            _ => return Err("inconsistent HEP TLS settings"),
        };
        Ok((config, trust))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsafe() {
        let base = "[hep]\ncapture_id=1\ntransport='tcp'\ndestination='127.0.0.1:9060'\n";
        assert!(Settings::parse(base).is_ok());
        assert!(Settings::parse("").ok().unwrap().0.hep.is_none());
        for suffix in [
            "queue_capacity=0",
            "queue_max_bytes=1024",
            "sample_basis_points=10001",
            "body='raw'",
            "server_name='x'",
            "timeout_ms=50000",
            "ingress=false\negress=false",
        ] {
            assert!(Settings::parse(&format!("{base}{suffix}")).is_err());
        }
        for (old, new) in [
            ("127.0.0.1", "0.0.0.0"),
            ("127.0.0.1", "8.8.8.8"),
            ("tcp", "tls"),
            ("tcp", "http"),
            ("9060", "0"),
        ] {
            assert!(Settings::parse(&base.replace(old, new)).is_err());
        }
    }
}
