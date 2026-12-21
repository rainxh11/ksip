//! Narrow SIP Digest SHA-256 qop=auth verification for the synthetic registrar.
//! Credentials are precomputed HA1 values. The caller must match From/To identities,
//! enforce transport policy, and deduplicate transactions before verification.
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io::Read, net::SocketAddr};
use subtle::ConstantTimeEq;

const MAX_CREDENTIAL_BYTES: usize = 16 * 1024;
const MAX_USERS: usize = 64;
const MAX_NONCES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidCredentials,
    InvalidConfiguration,
    Unauthorized,
    LimitExceeded,
    ClockRegression,
    TimeOverflow,
    EntropyUnavailable,
}

/// Precomputed credentials. Deliberately does not implement Debug.
#[derive(Clone)]
pub struct Credentials {
    realm: String,
    users: BTreeMap<String, [u8; 32]>,
}

fn username_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn realm_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn decode_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    let mut result = [0; 32];
    for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        result[i] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(result)
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}
impl Credentials {
    /// Parses strict UTF-8 `username:realm:lowercase-hex-HA1` lines.
    pub fn parse(bytes: &[u8], realm: &str) -> Result<Self, AuthError> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_BYTES || !realm_ok(realm) {
            return Err(AuthError::InvalidCredentials);
        }
        let content = std::str::from_utf8(bytes).map_err(|_| AuthError::InvalidCredentials)?;
        let mut users = BTreeMap::new();
        for line in content.lines() {
            if line.is_empty() || line.contains('\r') {
                return Err(AuthError::InvalidCredentials);
            }
            let mut fields = line.split(':');
            let user = fields.next().ok_or(AuthError::InvalidCredentials)?;
            let line_realm = fields.next().ok_or(AuthError::InvalidCredentials)?;
            let ha1 = fields
                .next()
                .and_then(decode_hex)
                .ok_or(AuthError::InvalidCredentials)?;
            if !username_ok(user)
                || line_realm != realm
                || fields.next().is_some()
                || users.insert(user.to_owned(), ha1).is_some()
                || users.len() > MAX_USERS
            {
                return Err(AuthError::InvalidCredentials);
            }
        }
        if users.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(Self {
            realm: realm.to_owned(),
            users,
        })
    }
    pub fn aors(&self) -> Vec<String> {
        self.users
            .keys()
            .map(|user| format!("sip:{user}@{}", self.realm))
            .collect()
    }
}

/// A challenge token and its public realm. Do not log the token.
pub struct Challenge {
    pub realm: String,
    pub nonce: String,
}
/// Parsed authorization fields, borrowed from a bounded SIP message.
pub struct DigestFields<'a> {
    pub username: &'a str,
    pub realm: &'a str,
    pub nonce: &'a str,
    pub uri: &'a str,
    pub response: &'a str,
    pub algorithm: &'a str,
    pub qop: &'a str,
    pub nc: &'a str,
    pub cnonce: &'a str,
}
impl<'a> DigestFields<'a> {
    /// Parse one bounded Digest header, rejecting duplicates, escapes and unsupported fields.
    pub fn parse(value: &'a str) -> Result<Self, AuthError> {
        if value.len() > 2048 || !value.is_ascii() || value.bytes().any(|b| b < 32 || b == 127) {
            return Err(AuthError::Unauthorized);
        }
        let (scheme, rest) = value.split_once(' ').ok_or(AuthError::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("Digest") {
            return Err(AuthError::Unauthorized);
        }
        let mut slots: [Option<&str>; 9] = [None; 9];
        for item in rest.split(',') {
            let (name, raw) = item.trim().split_once('=').ok_or(AuthError::Unauthorized)?;
            let name = name.trim();
            let raw = raw.trim();
            let parsed = if let Some(quoted) = raw.strip_prefix('"') {
                quoted.strip_suffix('"').ok_or(AuthError::Unauthorized)?
            } else {
                raw
            };
            if parsed.is_empty()
                || parsed
                    .bytes()
                    .any(|b| b == b'"' || b == b'\\' || b <= 32 || b == 127)
            {
                return Err(AuthError::Unauthorized);
            }
            let index = match name {
                "username" => 0,
                "realm" => 1,
                "nonce" => 2,
                "uri" => 3,
                "response" => 4,
                "algorithm" => 5,
                "qop" => 6,
                "nc" => 7,
                "cnonce" => 8,
                _ => return Err(AuthError::Unauthorized),
            };
            if slots[index].replace(parsed).is_some() {
                return Err(AuthError::Unauthorized);
            }
        }
        Ok(Self {
            username: slots[0].ok_or(AuthError::Unauthorized)?,
            realm: slots[1].ok_or(AuthError::Unauthorized)?,
            nonce: slots[2].ok_or(AuthError::Unauthorized)?,
            uri: slots[3].ok_or(AuthError::Unauthorized)?,
            response: slots[4].ok_or(AuthError::Unauthorized)?,
            algorithm: slots[5].ok_or(AuthError::Unauthorized)?,
            qop: slots[6].ok_or(AuthError::Unauthorized)?,
            nc: slots[7].ok_or(AuthError::Unauthorized)?,
            cnonce: slots[8].ok_or(AuthError::Unauthorized)?,
        })
    }
}

struct Nonce {
    source: SocketAddr,
    user: String,
    expires_at: u64,
}
/// Per-process, bounded one-use challenge store. Exclusive access serializes verification.
pub struct Authenticator {
    credentials: Credentials,
    ttl_seconds: u32,
    nonces: BTreeMap<String, Nonce>,
    last_now: u64,
}
impl Authenticator {
    pub fn new(credentials: Credentials, ttl_seconds: u32) -> Result<Self, AuthError> {
        if !(1..=300).contains(&ttl_seconds) {
            return Err(AuthError::InvalidConfiguration);
        }
        Ok(Self {
            credentials,
            ttl_seconds,
            nonces: BTreeMap::new(),
            last_now: 0,
        })
    }
    /// Issue one source- and user-bound challenge for an existing account.
    pub fn challenge(
        &mut self,
        now: u64,
        source: SocketAddr,
        user: &str,
    ) -> Result<Challenge, AuthError> {
        if now < self.last_now {
            return Err(AuthError::ClockRegression);
        }
        if !self.credentials.users.contains_key(user) {
            return Err(AuthError::Unauthorized);
        }
        let expires_at = now
            .checked_add(u64::from(self.ttl_seconds))
            .ok_or(AuthError::TimeOverflow)?;
        self.nonces.retain(|_, value| value.expires_at > now);
        if self.nonces.len() >= MAX_NONCES {
            return Err(AuthError::LimitExceeded);
        }
        let mut random = [0u8; 32];
        #[cfg(target_os = "linux")]
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| AuthError::EntropyUnavailable)?;
        #[cfg(not(target_os = "linux"))]
        return Err(AuthError::EntropyUnavailable);
        let nonce = hex(&random);
        if self.nonces.contains_key(&nonce) {
            return Err(AuthError::EntropyUnavailable);
        }
        self.nonces.insert(
            nonce.clone(),
            Nonce {
                source,
                user: user.to_owned(),
                expires_at,
            },
        );
        self.last_now = now;
        Ok(Challenge {
            realm: self.credentials.realm.clone(),
            nonce,
        })
    }
    /// Verifies and consumes the bound nonce. A matched nonce is consumed even on a bad digest.
    pub fn verify(
        &mut self,
        now: u64,
        source: SocketAddr,
        expected_user: &str,
        method: &str,
        request_uri: &str,
        fields: DigestFields<'_>,
    ) -> Result<String, AuthError> {
        if now < self.last_now {
            return Err(AuthError::ClockRegression);
        }
        if fields.nonce.len() != 64
            || !fields
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(AuthError::Unauthorized);
        }
        let Some(nonce) = self.nonces.get(fields.nonce) else {
            return Err(AuthError::Unauthorized);
        };
        if nonce.source != source
            || nonce.user != expected_user
            || fields.username != expected_user
            || fields.realm != self.credentials.realm
            || nonce.expires_at <= now
        {
            return Err(AuthError::Unauthorized);
        }
        self.nonces.remove(fields.nonce);
        self.last_now = now;
        let Some(ha1) = self.credentials.users.get(expected_user) else {
            return Err(AuthError::Unauthorized);
        };
        if method != "REGISTER"
            || fields.uri != request_uri
            || request_uri.len() > 512
            || request_uri.is_empty()
            || !request_uri.is_ascii()
            || request_uri.bytes().any(|b| b <= 32 || b == 127)
            || fields.algorithm != "SHA-256"
            || fields.qop != "auth"
            || fields.nc != "00000001"
            || fields.cnonce.is_empty()
            || fields.cnonce.len() > 128
            || !fields
                .cnonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(AuthError::Unauthorized);
        }
        let supplied = decode_hex(fields.response).ok_or(AuthError::Unauthorized)?;
        let ha2 = Sha256::digest(format!("{method}:{request_uri}").as_bytes());
        let expected = Sha256::digest(
            format!(
                "{}:{}:{}:{}:auth:{}",
                hex(ha1),
                fields.nonce,
                fields.nc,
                fields.cnonce,
                hex(&ha2)
            )
            .as_bytes(),
        );
        if !bool::from(expected.as_slice().ct_eq(&supplied)) {
            return Err(AuthError::Unauthorized);
        }
        Ok(format!("sip:{expected_user}@{}", self.credentials.realm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const REALM: &str = "sip.lab.invalid";
    const HA1: &str = "3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc";
    const RESPONSE: &str = "12d84ddbd4e5225386789b425fc21bfeba43f8c97246dd7cba09e1baa79f532a";
    const URI: &str = "sip:sip.lab.invalid";
    fn source() -> SocketAddr {
        "127.0.0.1:5061".parse().unwrap()
    }
    fn auth() -> Authenticator {
        let credentials =
            Credentials::parse(format!("alice:{REALM}:{HA1}\n").as_bytes(), REALM).unwrap();
        Authenticator::new(credentials, 30).unwrap()
    }
    fn fields<'a>(nonce: &'a str, response: &'a str) -> DigestFields<'a> {
        DigestFields {
            username: "alice",
            realm: REALM,
            nonce,
            uri: URI,
            response,
            algorithm: "SHA-256",
            qop: "auth",
            nc: "00000001",
            cnonce: "clientnonce",
        }
    }
    fn seed(a: &mut Authenticator) -> String {
        let nonce = "00".repeat(32);
        a.nonces.insert(
            nonce.clone(),
            Nonce {
                source: source(),
                user: "alice".into(),
                expires_at: 30,
            },
        );
        nonce
    }
    #[test]
    fn authorization_parser_rejects_ambiguity_and_injection() {
        let good = format!(
            "Digest username=\"alice\", realm=\"{REALM}\", nonce=\"{}\", uri=\"{URI}\", response=\"{RESPONSE}\", algorithm=SHA-256, qop=auth, nc=00000001, cnonce=\"clientnonce\"",
            "00".repeat(32)
        );
        let parsed = DigestFields::parse(&good).unwrap();
        assert_eq!(parsed.username, "alice");
        for bad in [
            format!("{good}, username=alice"),
            format!("{good}, unknown=x"),
            good.replace("alice\"", "ali\\ce\""),
            format!("{good}\r\nX: y"),
            good.replace("qop=auth", "qop=\"auth"),
            good.replace("Digest ", "Basic "),
        ] {
            assert!(
                DigestFields::parse(&bad).is_err(),
                "accepted malformed authorization"
            );
        }
    }
    #[test]
    fn reference_vector_and_single_use() {
        let mut a = auth();
        let nonce = seed(&mut a);
        assert_eq!(
            a.verify(
                1,
                source(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, RESPONSE)
            ),
            Ok("sip:alice@sip.lab.invalid".into())
        );
        assert_eq!(
            a.verify(
                1,
                source(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, RESPONSE)
            ),
            Err(AuthError::Unauthorized)
        );
    }
    #[test]
    fn bound_source_expiry_and_failed_digest_consumption() {
        let mut a = auth();
        let nonce = seed(&mut a);
        assert_eq!(
            a.verify(
                1,
                "127.0.0.1:5062".parse().unwrap(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, RESPONSE)
            ),
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            a.verify(
                1,
                source(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, &"00".repeat(32))
            ),
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            a.verify(
                1,
                source(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, RESPONSE)
            ),
            Err(AuthError::Unauthorized)
        );
        let nonce = seed(&mut a);
        assert_eq!(
            a.verify(
                30,
                source(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, RESPONSE)
            ),
            Err(AuthError::Unauthorized)
        );
    }
    #[test]
    fn issues_distinct_random_challenges_and_rejects_unknown() {
        let mut a = auth();
        let first = a.challenge(1, source(), "alice").unwrap();
        let second = a.challenge(1, source(), "alice").unwrap();
        assert_ne!(first.nonce, second.nonce);
        assert_eq!(first.nonce.len(), 64);
        assert!(matches!(
            a.challenge(1, source(), "mallory"),
            Err(AuthError::Unauthorized)
        ));
        assert!(matches!(
            a.challenge(0, source(), "alice"),
            Err(AuthError::ClockRegression)
        ));
    }
    #[test]
    fn rejects_bad_protocol_fields_and_keeps_nonce_quota_bounded() {
        let mut a = auth();
        let nonce = seed(&mut a);
        let mut wrong = fields(&nonce, RESPONSE);
        wrong.qop = "auth-int";
        assert_eq!(
            a.verify(1, source(), "alice", "REGISTER", URI, wrong),
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            a.verify(
                1,
                source(),
                "alice",
                "REGISTER",
                URI,
                fields(&nonce, RESPONSE)
            ),
            Err(AuthError::Unauthorized)
        );
        for i in 0..MAX_NONCES {
            a.nonces.insert(
                format!("{i:064x}"),
                Nonce {
                    source: source(),
                    user: "alice".into(),
                    expires_at: 20,
                },
            );
        }
        assert!(matches!(
            a.challenge(2, source(), "alice"),
            Err(AuthError::LimitExceeded)
        ));
        assert!(a.challenge(20, source(), "alice").is_ok());
    }
    #[test]
    fn rejects_malformed_credential_records() {
        for line in [
            "",
            "alice:sip.lab.invalid:00",
            "alice:wrong:3ebb10d34efb8026740b4762f71a19367e06e4a78bafc98ffe2db7a640aef5fc",
            "alice:sip.lab.invalid:3EBB10D34EFB8026740B4762F71A19367E06E4A78BAFC98FFE2DB7A640AEF5FC",
        ] {
            assert!(Credentials::parse(line.as_bytes(), REALM).is_err());
        }
        let duplicate = format!("alice:{REALM}:{HA1}\nalice:{REALM}:{HA1}\n");
        assert!(Credentials::parse(duplicate.as_bytes(), REALM).is_err());
    }
}
