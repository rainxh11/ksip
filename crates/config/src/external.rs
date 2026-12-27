//! Host-only, immutable single-deployment grants. No guest config serialization.
use super::{ConfigError, private_endpoint};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::SocketAddr};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub application: String,
    pub tenant: String,
    pub components: Vec<String>,
    pub stores: usize,
    pub timeout_ms: u64,
    pub bytes: usize,
    #[serde(default)]
    pub guest_secrets: std::collections::BTreeMap<String, String>,
    pub fuel: Option<u64>,
    #[serde(default)]
    pub lab_plaintext: bool,
    #[serde(default)]
    pub tcp: Vec<SocketAddr>,
    #[serde(default)]
    pub dns: Vec<Pin>,
    #[serde(default)]
    pub http: Vec<Origin>,
    #[serde(default)]
    pub service: Vec<Service>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub address: SocketAddr,
    pub host: String,
    pub ca_file: Option<String>,
    pub secret_file: String,
    pub epoch: u64,
    pub connections: usize,
    pub timeout_ms: u64,
    pub kind: Kind,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Kind {
    Http {
        get: Vec<String>,
        post: Vec<String>,
    },
    Redis {
        user: String,
        prefix: String,
        operations: Vec<String>,
    },
    Postgres {
        user: String,
        database: String,
        statements: std::collections::BTreeMap<String, Statement>,
    },
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub sql: String,
    pub write: bool,
}

fn identifier(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Service {
    fn valid(&self, plaintext: bool) -> bool {
        identifier(&self.name)
            && hostname(&self.host)
            && file_ref(&self.secret_file)
            && !self.secret_file.ends_with("-guest")
            && self.ca_file.as_deref().map_or(plaintext, file_ref)
            && self.epoch > 0
            && (1..=8).contains(&self.connections)
            && (1..=2000).contains(&self.timeout_ms)
            && match &self.kind {
                Kind::Http { get, post } => {
                    (1..=32).contains(&(get.len() + post.len()))
                        && get.iter().chain(post).all(|p| safe_path(p))
                }
                Kind::Redis {
                    user,
                    prefix,
                    operations,
                } => {
                    identifier(user)
                        && prefix.strip_suffix(':').is_some_and(identifier)
                        && (1..=4).contains(&operations.len())
                        && operations
                            .iter()
                            .all(|op| matches!(op.as_str(), "get" | "set" | "increment" | "delete"))
                }
                Kind::Postgres {
                    user,
                    database,
                    statements,
                } => {
                    identifier(user)
                        && identifier(database)
                        && (1..=32).contains(&statements.len())
                        && statements.iter().all(|(name, s)| {
                            identifier(name)
                                && (1..=2048).contains(&s.sql.len())
                                && !s.sql.contains('\0')
                        })
                }
            }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub name: String,
    pub address: std::net::Ipv4Addr,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub host: String,
    pub address: SocketAddr,
    pub ca_file: Option<String>,
    pub paths: Vec<String>,
}

pub fn safe_path(path: &str) -> bool {
    path.len() <= 256
        && path.strip_prefix('/').is_some_and(|s| {
            s.split('/').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
        })
}

fn hostname(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.ends_with(|c: char| c.is_ascii_lowercase())
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.ends_with('-')
                && !part.starts_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn file_ref(name: &str) -> bool {
    name.strip_prefix("/run/ksip/").is_some_and(|base| {
        (1..=64).contains(&base.len())
            && !base.starts_with('.')
            && base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

impl Profile {
    pub fn approved(&self, component: &[u8]) -> bool {
        self.components
            .contains(&format!("{:x}", Sha256::digest(component)))
    }

    pub fn validate(
        &self,
        component: &[u8],
        domain: &str,
        sip: &[SocketAddr],
    ) -> Result<(), ConfigError> {
        let invalid = ConfigError("invalid external grant or component identity");
        let mut names = BTreeSet::new();
        let mut authorities = BTreeSet::new();
        let mut services = BTreeSet::new();
        let endpoint = |addr: &SocketAddr| {
            private_endpoint(*addr)
                && !sip.contains(addr)
                && addr.port() >= 1024
                && !matches!(addr.port(), 2375 | 2376 | 4317 | 4318 | 5060 | 5061 | 9090)
        };
        if self.tenant != domain
            || !hostname(domain)
            || !(1..=48).contains(&self.application.len())
            || !self
                .application
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !(1..=8).contains(&self.components.len())
            || !self.approved(component)
            || self.components.iter().any(|s| {
                s.len() != 64
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            || !(1..=16).contains(&self.stores)
            || !(1..=450).contains(&self.timeout_ms)
            || !(1024..=65536).contains(&self.bytes)
            || !matches!(self.fuel, None | Some(1..=500_000_000))
            || self.guest_secrets.len() > 4
            || (!self.guest_secrets.is_empty() && self.tcp.is_empty())
            || self.guest_secrets.iter().any(|(name, file)| {
                !file_ref(file)
                    || !file.ends_with("-guest")
                    || !(1..=48).contains(&name.len())
                    || !name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            })
            || self.tcp.len() > 16
            || self.dns.len() > 16
            || self.http.len() > 8
            || self.service.len() > 8
            || self.service.iter().any(|svc| {
                !endpoint(&svc.address)
                    || self.tcp.contains(&svc.address)
                    || !services.insert(&svc.name)
                    || !svc.valid(self.lab_plaintext)
            })
            || self.tcp.iter().any(|a| !endpoint(a))
            || self.dns.iter().any(|pin| {
                !hostname(&pin.name)
                    || !names.insert(&pin.name)
                    || !self.tcp.iter().any(|a| a.ip() == pin.address)
            })
            || self.http.iter().any(|origin| {
                !endpoint(&origin.address)
                    || !hostname(&origin.host)
                    || self.tcp.contains(&origin.address)
                    || !authorities.insert((&origin.host, origin.address.port()))
                    || !origin
                        .ca_file
                        .as_deref()
                        .map_or(self.lab_plaintext, file_ref)
                    || !(1..=32).contains(&origin.paths.len())
                    || !origin.paths.iter().all(|s| safe_path(s))
            })
        {
            return Err(invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_numeric_pins_only() {
        let mut p: Profile = toml::from_str(&format!(
            r#"
application = "probe"
tenant = "lab.invalid"
components = ["{:x}"]
stores = 2
timeout_ms = 200
bytes = 1024
tcp = ["172.19.1.10:9000"]
"#,
            Sha256::digest(b"guest")
        ))
        .unwrap();
        assert!(p.validate(b"guest", "lab.invalid", &[]).is_ok());
        assert!(p.validate(b"other", "lab.invalid", &[]).is_err());
        assert!(p.validate(b"guest", "other.invalid", &[]).is_err());
        assert!(p.validate(b"guest", "lab.invalid", &p.tcp).is_err());
        for endpoint in [
            "[::ffff:172.19.1.10]:9000",
            "169.254.169.254:8080",
            "127.0.0.1:9000",
            "10.0.0.2:5060",
            "10.0.0.2:9090",
            "10.0.0.255:9000",
            "0.0.0.0:9000",
        ] {
            p.tcp[0] = endpoint.parse().unwrap();
            assert!(p.validate(b"guest", "lab.invalid", &[]).is_err());
        }
    }
    #[test]
    fn canonical_origins_and_paths_only() {
        for path in [
            "//allow", "/a/../b", "/%2e", "/../", "/a?b", "/a\\b", "/a#b",
        ] {
            assert!(!safe_path(path));
        }
        for name in [
            "a.",
            "127.0.0.1",
            "x@billing.internal",
            "x:90",
            "a..b",
            "ABC.lab",
            "[::1]",
        ] {
            assert!(!hostname(name));
        }
        assert!(!file_ref("/run/ksip/../secret"));
    }
}
