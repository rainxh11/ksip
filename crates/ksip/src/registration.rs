//! Bounded, native REGISTER processing. No guest execution or relay occurs here.
use ksip_registrar::{
    Changes, ContactUpdate, Error as RegistrarError, Limits, RegisterError as CommitError,
    Registrar, Registration,
    auth::{AuthError, Authenticator, Credentials, DigestFields},
};
use ksip_sip::{Message, RegisterContact, RegisterError, StartLine};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

const CACHE_LIMIT: usize = 1024;
const CACHE_SECONDS: u64 = 32;
const MAX_REGISTER_DATAGRAM: usize = 8192;
enum PrepareError {
    InvalidResponse,
    Allocation,
}
struct Cached {
    peer: SocketAddr,
    request_digest: [u8; 32],
    response: Vec<u8>,
    expires_at: u64,
}
/// A host-owned, currently registered destination.
pub struct Resolved {
    pub uri: String,
    pub peer: SocketAddr,
}
/// Exclusive ownership serializes nonce use, binding commits and transaction cache updates.
pub struct Server {
    domain: String,
    nonce_ttl_seconds: u32,
    auth: Authenticator,
    registrar: Registrar,
    cache: Vec<Cached>,
}
impl Server {
    pub fn new(
        domain: String,
        credentials: Credentials,
        nonce_ttl_seconds: u32,
    ) -> Result<Self, &'static str> {
        let aors = credentials.aors();
        let borrowed: Vec<_> = aors.iter().map(String::as_str).collect();
        let registrar = Registrar::new(Limits::default(), &borrowed)
            .map_err(|_| "invalid registrar configuration")?;
        let auth = Authenticator::new(credentials, nonce_ttl_seconds)
            .map_err(|_| "invalid registrar configuration")?;
        Ok(Self {
            domain,
            nonce_ttl_seconds,
            auth,
            registrar,
            cache: Vec::new(),
        })
    }
    /// Check that an authenticated registration still contains this exact source flow.
    pub fn source_active(&mut self, aor: &str, contact: &str, peer: SocketAddr, now: u64) -> bool {
        self.registrar.lookup(now, aor).is_ok_and(|bindings| {
            bindings.iter().any(|binding| {
                binding.uri == contact
                    && binding
                        .flow
                        .as_deref()
                        .and_then(|flow| flow.parse::<SocketAddr>().ok())
                        == Some(peer)
            })
        })
    }
    /// Resolve the highest-priority live host-validated flow for a local AoR.
    pub fn resolve(&mut self, aor: &str, now: u64) -> Option<Resolved> {
        self.registrar
            .lookup(now, aor)
            .ok()?
            .into_iter()
            .find_map(|binding| {
                let peer = binding.flow.as_deref()?.parse::<SocketAddr>().ok()?;
                Some(Resolved {
                    uri: binding.uri,
                    peer,
                })
            })
    }
    /// Recheck both ends immediately before an uncommitted call is forwarded.
    pub fn resolve_call(
        &mut self,
        source_aor: &str,
        source_contact: &str,
        source_peer: SocketAddr,
        recipient_aor: &str,
        now: u64,
    ) -> Option<Resolved> {
        if !self.source_active(source_aor, source_contact, source_peer, now) {
            return None;
        }
        self.resolve(recipient_aor, now)
    }
    /// Process a syntactically parsed REGISTER. Responses are returned for sending
    /// only to the datagram source; malformed requests do not receive a response.
    pub fn handle(
        &mut self,
        message: &Message,
        raw: &[u8],
        peer: SocketAddr,
        now: u64,
    ) -> Option<Vec<u8>> {
        if raw.len() > MAX_REGISTER_DATAGRAM {
            return None;
        }
        let request_digest: [u8; 32] = Sha256::digest(raw).into();
        self.cache.retain(|entry| entry.expires_at > now);
        if let Some(entry) = self
            .cache
            .iter()
            .find(|entry| entry.peer == peer && entry.request_digest == request_digest)
        {
            return Some(entry.response.clone());
        }
        let fields = match message.register_fields(&self.domain, peer) {
            Ok(fields) => fields,
            Err(RegisterError::Malformed) => return None,
            Err(RegisterError::Unauthorized) => return local(message, 403, "Forbidden"),
        };
        let Some(authorization) = fields.authorization else {
            if self.cache.len() >= CACHE_LIMIT || self.cache.try_reserve(1).is_err() {
                return local(message, 503, "Service Unavailable");
            }
            return match self.auth.challenge(now, peer, fields.user) {
                Ok(challenge) => {
                    let response = message
                        .register_challenge(&challenge.realm, &challenge.nonce)
                        .ok()?;
                    let mut saved_response = Vec::new();
                    if saved_response.try_reserve_exact(response.len()).is_err() {
                        return local(message, 503, "Service Unavailable");
                    }
                    saved_response.extend_from_slice(&response);
                    self.cache.push(Cached {
                        peer,
                        request_digest,
                        response: saved_response,
                        expires_at: now
                            .saturating_add(u64::from(self.nonce_ttl_seconds).min(CACHE_SECONDS)),
                    });
                    Some(response)
                }
                Err(AuthError::Unauthorized) => local(message, 403, "Forbidden"),
                Err(_) => local(message, 503, "Service Unavailable"),
            };
        };
        let Ok(digest) = DigestFields::parse(authorization) else {
            return local(message, 403, "Forbidden");
        };
        let StartLine::Request { uri, .. } = message.start_line() else {
            return None;
        };
        let Ok(principal) = self
            .auth
            .verify(now, peer, fields.user, "REGISTER", uri, digest)
        else {
            return local(message, 403, "Forbidden");
        };
        // Reserve all cache allocations before publishing any registrar mutation.
        if self.cache.len() >= CACHE_LIMIT || self.cache.try_reserve(1).is_err() {
            return local(message, 503, "Service Unavailable");
        }
        let changes = match fields.contact {
            RegisterContact::Query => Changes::Contacts(Vec::new()),
            RegisterContact::Wildcard => Changes::Wildcard,
            RegisterContact::Binding { uri, expires } => Changes::Contacts(vec![ContactUpdate {
                uri: uri.to_owned(),
                expires,
                q: 1000,
                flow: Some(peer.to_string()),
            }]),
        };
        let registration = Registration {
            aor: principal.clone(),
            call_id: fields.call_id.to_owned(),
            cseq: fields.cseq,
            updates: changes,
        };
        // Stage only this AoR and construct the response before committing it.
        let prepared = self
            .registrar
            .register_with(now, &principal, registration, |bindings| {
                let contacts: Vec<_> = bindings
                    .iter()
                    .map(|binding| {
                        (
                            binding.uri.as_str(),
                            binding
                                .expires_at
                                .saturating_sub(now)
                                .min(u64::from(u32::MAX)) as u32,
                        )
                    })
                    .collect();
                let response = message
                    .register_ok(&contacts)
                    .map_err(|_| PrepareError::InvalidResponse)?;
                let mut saved = Vec::new();
                saved
                    .try_reserve_exact(response.len())
                    .map_err(|_| PrepareError::Allocation)?;
                saved.extend_from_slice(&response);
                Ok((response, saved))
            });
        let (response, saved_response) = match prepared {
            Ok(prepared) => prepared,
            Err(CommitError::Registrar(RegistrarError::StaleSequence)) => {
                return local(message, 500, "Server Internal Error");
            }
            Err(CommitError::Registrar(
                RegistrarError::Unauthorized | RegistrarError::InvalidIdentity,
            )) => return local(message, 403, "Forbidden"),
            Err(CommitError::Prepare(PrepareError::InvalidResponse)) => {
                return local(message, 500, "Server Internal Error");
            }
            Err(_) => return local(message, 503, "Service Unavailable"),
        };
        self.cache.push(Cached {
            peer,
            request_digest,
            response: saved_response,
            expires_at: now.saturating_add(CACHE_SECONDS),
        });
        Some(response)
    }
}
fn local(message: &Message, status: u16, reason: &str) -> Option<Vec<u8>> {
    message.local_response(status, reason).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;
    fn hash(s: &str) -> String {
        Sha256::digest(s.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    fn request(seq: u32, branch: &str, contact: &str, auth: Option<&str>) -> Vec<u8> {
        let auth = auth.map_or(String::new(), |value| format!("Authorization: {value}\r\n"));
        format!("REGISTER sip:sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-{branch}\r\nFrom: <sip:alice@sip.lab.invalid>;tag=client\r\nTo: <sip:alice@sip.lab.invalid>\r\nCall-ID: synthetic-register\r\nCSeq: {seq} REGISTER\r\nMax-Forwards: 70\r\n{contact}{auth}Content-Length: 0\r\n\r\n").into_bytes()
    }
    fn send(server: &mut Server, raw: &[u8], peer: SocketAddr, now: u64) -> Vec<u8> {
        let message = Message::parse_datagram(raw, &ParseLimits::default()).unwrap();
        server.handle(&message, raw, peer, now).unwrap()
    }
    fn authorization(nonce: &str, response_override: Option<&str>) -> String {
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let ha2 = hash("REGISTER:sip:sip.lab.invalid");
        let response = hash(&format!("{ha1}:{nonce}:00000001:clientnonce:auth:{ha2}"));
        let response = response_override.unwrap_or(&response);
        format!(
            "Digest username=\"alice\", realm=\"sip.lab.invalid\", nonce=\"{nonce}\", uri=\"sip:sip.lab.invalid\", response=\"{response}\", algorithm=SHA-256, qop=auth, nc=00000001, cnonce=\"clientnonce\""
        )
    }
    fn nonce(response: &[u8]) -> String {
        let value = std::str::from_utf8(response).unwrap();
        value
            .split("nonce=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    }
    fn challenge(
        server: &mut Server,
        peer: SocketAddr,
        now: u64,
        seq: u32,
        branch: &str,
        contact: &str,
    ) -> String {
        let packet = request(seq, branch, contact, None);
        let response = send(server, &packet, peer, now);
        assert!(response.starts_with(b"SIP/2.0 401 "));
        assert_eq!(response, send(server, &packet, peer, now));
        nonce(&response)
    }
    #[test]
    fn challenge_register_retransmit_replay_query_and_wildcard() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let credentials = Credentials::parse(
            format!("alice:sip.lab.invalid:{ha1}\n").as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let contact = "Contact: <sip:alice@127.0.0.1:5061>;expires=60\r\n";
        let n = challenge(&mut server, peer, 0, 1, "challenge", contact);
        let auth = authorization(&n, None);
        let packet = request(2, "authorized", contact, Some(&auth));
        let response = send(&mut server, &packet, peer, 1);
        assert!(response.starts_with(b"SIP/2.0 200 "));
        assert!(
            response
                .windows(b"Contact: <sip:alice@127.0.0.1:5061>;expires=60".len())
                .any(|v| v == b"Contact: <sip:alice@127.0.0.1:5061>;expires=60")
        );
        assert_eq!(response, send(&mut server, &packet, peer, 1));
        assert!(
            send(
                &mut server,
                &request(3, "replay", contact, Some(&auth)),
                peer,
                2
            )
            .starts_with(b"SIP/2.0 403 ")
        );
        let n = challenge(&mut server, peer, 3, 4, "query-c", "");
        let result = send(
            &mut server,
            &request(5, "query", "", Some(&authorization(&n, None))),
            peer,
            3,
        );
        assert!(result.starts_with(b"SIP/2.0 200 "));
        assert!(
            result
                .windows(b";expires=58".len())
                .any(|v| v == b";expires=58")
        );
        let wildcard = "Contact: *\r\nExpires: 0\r\n";
        let n = challenge(&mut server, peer, 4, 6, "wild-c", wildcard);
        let result = send(
            &mut server,
            &request(7, "wild", wildcard, Some(&authorization(&n, None))),
            peer,
            4,
        );
        assert!(result.starts_with(b"SIP/2.0 200 "));
        assert!(!result.windows(b"Contact:".len()).any(|v| v == b"Contact:"));
    }
    #[test]
    fn bad_source_wrong_digest_and_stale_sequence_fail_closed() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let credentials = Credentials::parse(
            format!("alice:sip.lab.invalid:{ha1}\n").as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let contact = "Contact: <sip:alice@127.0.0.1:5061>;expires=60\r\n";
        let wrong_contact = "Contact: <sip:alice@127.0.0.1:5062>;expires=60\r\n";
        assert!(
            send(
                &mut server,
                &request(1, "bad-contact", wrong_contact, None),
                peer,
                0
            )
            .starts_with(b"SIP/2.0 403 ")
        );
        let n = challenge(&mut server, peer, 0, 1, "wrong-c", contact);
        assert!(
            send(
                &mut server,
                &request(
                    2,
                    "wrong",
                    contact,
                    Some(&authorization(&n, Some(&"0".repeat(64))))
                ),
                peer,
                0
            )
            .starts_with(b"SIP/2.0 403 ")
        );
        let n = challenge(&mut server, peer, 1, 3, "ok-c", contact);
        assert!(
            send(
                &mut server,
                &request(4, "ok", contact, Some(&authorization(&n, None))),
                peer,
                1
            )
            .starts_with(b"SIP/2.0 200 ")
        );
        let n = challenge(&mut server, peer, 2, 5, "stale-c", contact);
        assert!(
            send(
                &mut server,
                &request(4, "stale", contact, Some(&authorization(&n, None))),
                peer,
                2
            )
            .starts_with(b"SIP/2.0 500 ")
        );
        let huge = vec![b'a'; MAX_REGISTER_DATAGRAM + 1];
        let parsed = Message::parse_datagram(
            &request(1, "unused", contact, None),
            &ParseLimits::default(),
        )
        .unwrap();
        assert!(server.handle(&parsed, &huge, peer, 2).is_none());
    }
    #[test]
    fn cached_challenge_expires_with_nonce_and_register_cache_is_bounded() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let credentials = Credentials::parse(
            format!("alice:sip.lab.invalid:{ha1}\n").as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let packet = request(
            1,
            "same-challenge",
            "Contact: <sip:alice@127.0.0.1:5061>;expires=60\r\n",
            None,
        );
        let first = send(&mut server, &packet, peer, 0);
        assert_eq!(first, send(&mut server, &packet, peer, 29));
        let next = send(&mut server, &packet, peer, 30);
        assert!(next.starts_with(b"SIP/2.0 401 "));
        assert_ne!(nonce(&first), nonce(&next));
        assert_eq!(server.cache.len(), 1);
    }
    #[test]
    fn registered_flow_resolution_rechecks_identity_source_and_expiry() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let credentials = Credentials::parse(
            format!("alice:sip.lab.invalid:{ha1}\n").as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let contact = "Contact: <sip:alice@127.0.0.1:5061>;expires=2\r\n";
        let n = challenge(&mut server, peer, 0, 1, "flow-c", contact);
        assert!(
            send(
                &mut server,
                &request(2, "flow", contact, Some(&authorization(&n, None))),
                peer,
                0
            )
            .starts_with(b"SIP/2.0 200 ")
        );
        let aor = "sip:alice@sip.lab.invalid";
        let uri = "sip:alice@127.0.0.1:5061";
        assert!(server.source_active(aor, uri, peer, 1));
        assert!(!server.source_active(aor, uri, "127.0.0.1:5062".parse().unwrap(), 1));
        assert!(!server.source_active(aor, "sip:alice@127.0.0.1:5062", peer, 1));
        let resolved = server.resolve(aor, 1).unwrap();
        assert_eq!((resolved.uri.as_str(), resolved.peer), (uri, peer));
        assert!(!server.source_active(aor, uri, peer, 2));
        assert!(server.resolve(aor, 2).is_none());
    }
    #[test]
    fn pending_call_rechecks_source_and_destination_expiry_and_unregister() {
        let domain = "sip.lab.invalid";
        let alice = "sip:alice@sip.lab.invalid";
        let bob = "sip:bob@sip.lab.invalid";
        let alice_peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let bob_peer: SocketAddr = "127.0.0.1:5062".parse().unwrap();
        let alice_uri = "sip:alice@127.0.0.1:5061";
        let bob_uri = "sip:bob@127.0.0.1:5062";
        let alice_ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let bob_ha1 = hash("bob:sip.lab.invalid:synthetic-password");
        let credentials = Credentials::parse(
            format!("alice:{domain}:{alice_ha1}\nbob:{domain}:{bob_ha1}\n").as_bytes(),
            domain,
        )
        .unwrap();
        let mut server = Server::new(domain.into(), credentials, 30).unwrap();
        let bind = |aor: &str, uri: &str, peer: SocketAddr, expiry: u32| Registration {
            aor: aor.into(),
            call_id: format!("call-{aor}"),
            cseq: 1,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: uri.into(),
                expires: expiry,
                q: 1000,
                flow: Some(peer.to_string()),
            }]),
        };
        server
            .registrar
            .register(0, alice, bind(alice, alice_uri, alice_peer, 2))
            .unwrap();
        server
            .registrar
            .register(0, bob, bind(bob, bob_uri, bob_peer, 4))
            .unwrap();
        assert_eq!(
            server
                .resolve_call(alice, alice_uri, alice_peer, bob, 1)
                .unwrap()
                .peer,
            bob_peer
        );
        assert!(
            server
                .resolve_call(alice, alice_uri, alice_peer, bob, 2)
                .is_none()
        );
        server
            .registrar
            .register(
                2,
                alice,
                Registration {
                    aor: alice.into(),
                    call_id: "renew-a".into(),
                    cseq: 1,
                    updates: Changes::Contacts(vec![ContactUpdate {
                        uri: alice_uri.into(),
                        expires: 10,
                        q: 1000,
                        flow: Some(alice_peer.to_string()),
                    }]),
                },
            )
            .unwrap();
        assert!(
            server
                .resolve_call(alice, alice_uri, alice_peer, bob, 4)
                .is_none()
        );
        server
            .registrar
            .register(
                4,
                bob,
                Registration {
                    aor: bob.into(),
                    call_id: "renew-b".into(),
                    cseq: 1,
                    updates: Changes::Contacts(vec![ContactUpdate {
                        uri: bob_uri.into(),
                        expires: 10,
                        q: 1000,
                        flow: Some(bob_peer.to_string()),
                    }]),
                },
            )
            .unwrap();
        assert!(
            server
                .resolve_call(alice, alice_uri, alice_peer, bob, 4)
                .is_some()
        );
        server
            .registrar
            .register(
                4,
                bob,
                Registration {
                    aor: bob.into(),
                    call_id: "remove-b".into(),
                    cseq: 1,
                    updates: Changes::Wildcard,
                },
            )
            .unwrap();
        assert!(
            server
                .resolve_call(alice, alice_uri, alice_peer, bob, 4)
                .is_none()
        );
        server
            .registrar
            .register(
                4,
                bob,
                Registration {
                    aor: bob.into(),
                    call_id: "restore-b".into(),
                    cseq: 1,
                    updates: Changes::Contacts(vec![ContactUpdate {
                        uri: bob_uri.into(),
                        expires: 10,
                        q: 1000,
                        flow: Some(bob_peer.to_string()),
                    }]),
                },
            )
            .unwrap();
        server
            .registrar
            .register(
                4,
                alice,
                Registration {
                    aor: alice.into(),
                    call_id: "remove-a".into(),
                    cseq: 1,
                    updates: Changes::Wildcard,
                },
            )
            .unwrap();
        assert!(
            server
                .resolve_call(alice, alice_uri, alice_peer, bob, 4)
                .is_none()
        );
    }
}
