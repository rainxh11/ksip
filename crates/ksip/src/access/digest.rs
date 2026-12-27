//! Host-only authorization for a challenged outbound access INVITE.
//!
//! The caller associates `Binding` with the native transaction at admission;
//! neither the binding nor the private credential snapshot comes from a guest.
//! All returned actions are sensitive and must be handed directly to the native
//! transport owner, without logging or exposing them to the guest runtime.
use super::secrets;
use crate::{introspection::Identity, upstream_auth::RetryOnce};
use ksip_sip::Message;
use ksip_transaction::{Action, Engine, TransactionId, flow::Endpoint};

/// The identity was already attested and is pinned to this transaction and
/// routing generation at admission. Its validity is rechecked on challenge.
pub struct Binding<'a> {
    pub id: TransactionId,
    pub generation: u64,
    pub identity: &'a Identity,
    pub sip_user: &'a str,
    pub realm: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unmatched,
    Denied,
    InvalidChallenge,
    Stale,
}

#[derive(Clone, Copy)]
pub struct Timing {
    /// Transaction engine monotonic milliseconds.
    pub now: u64,
    /// Trusted Unix seconds for identity and credential expiry.
    pub wall: u64,
}

/// Match the trusted branch, reauthorize host-owned credentials, prepare the
/// ACK and retry, and commit them to the serialized native transaction owner.
/// The owner rechecks the snapshot revision, deadline and cancellation at
/// installation; no network effect is authorized before installation succeeds.
pub fn challenge(
    engine: &mut Engine,
    secrets: &secrets::Snapshot,
    binding: Binding<'_>,
    response: &Message,
    endpoint: Endpoint,
    timing: Timing,
) -> Result<Vec<Action>, Error> {
    let snapshot = engine
        .digest_snapshot(response, endpoint, timing.now)
        .ok_or(Error::Unmatched)?;
    if snapshot.id != binding.id || snapshot.generation != binding.generation {
        return Err(Error::Unmatched);
    }
    let credentials = secrets
        .authorize(binding.identity, binding.sip_user, timing.wall)
        .map_err(|_| Error::Denied)?;
    let retry = RetryOnce::new()
        .prepare(
            &snapshot.forwarded,
            response,
            endpoint.peer(),
            snapshot.peer,
            credentials.username,
            credentials.password,
            binding.realm,
        )
        .map_err(|_| Error::InvalidChallenge)?;
    let ack = retry.ack.ok_or(Error::InvalidChallenge)?;
    engine
        .install_digest_retry(&snapshot, response, &ack, &retry.request, timing.now)
        .ok_or(Error::Stale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_config::{AccessAccount, AccessConfig, IntrospectionConfig};
    use ksip_sip::ParseLimits;
    use ksip_transaction::{Config, RouteDecision};
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(1);

    fn snapshot() -> secrets::Snapshot {
        let dir = std::env::temp_dir().join(format!(
            "ksip-auth-adapter-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("secrets.json");
        fs::write(&path, r#"{"version":1,"created_at_unix":1000,"accounts":[{"username":"alice.t1","password":"synthetic-password"}]}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let config = AccessConfig {
            hide_via_topology: false,
            feature_events: None,
            dial_users: vec![],
            tenant_dial_users: Default::default(),
            ws_advertised: None,
            wss_advertised: None,
            advertised: "127.0.0.1:5060".parse().unwrap(),
            upstream: "127.0.0.1:5062".parse().unwrap(),
            allowed_sip_domain: "sip.lab.invalid".into(),
            upstream_realm: "asterisk".into(),
            credential_snapshot: "secrets.json".into(),
            credential_max_age_seconds: 60,
            pending_capacity: 8,
            max_transactions_per_flow: 64,
            registration_timeout_ms: 1000,
            accounts: vec![AccessAccount {
                sip_user: "alice".into(),
                identity_name: "alice".into(),
                tenant_code: "t1".into(),
                upstream_username: "alice.t1".into(),
            }],
            introspection: IntrospectionConfig {
                endpoint: "127.0.0.1:8081".parse().unwrap(),
                path: "/connect/introspect".into(),
                tenant_header: "t1".into(),
                basic_secret_ref: "env:KSIP_BASIC".into(),
                issuer: "https://identity.lab.invalid".into(),
                audience: "api-client".into(),
                timeout_ms: 1000,
                trusted_isolated_network: true,
            },
            push: None,
        };
        let snapshot = secrets::Snapshot::load(&dir.join("config.toml"), &config, 1000).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
        snapshot
    }

    fn identity() -> Identity {
        Identity {
            subject: "synthetic-subject".into(),
            tenant: "t1".into(),
            user: "alice".into(),
            expires_at: 1050,
        }
    }

    fn active() -> (Engine, TransactionId, Message, Endpoint) {
        let source = "127.0.0.1:5061".parse().unwrap();
        let target = "127.0.0.1:5062".parse().unwrap();
        let mut engine = Engine::new(Config {
            advertised: "127.0.0.1:5060".parse().unwrap(),
            trusted_ingress: source,
            upstream: target,
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk.invalid".into(),
            max_transactions: 8,
        });
        let wire = b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-test\r\nFrom: <sip:alice.t1@sip.lab.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: synthetic-call\r\nCSeq: 7 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:alice@client.invalid>\r\nContent-Length: 0\r\n\r\n";
        let incoming = Message::parse_datagram(wire, &ParseLimits::default()).unwrap();
        let routed = engine.receive(incoming, source, 0);
        let (id, revision) = routed
            .actions
            .iter()
            .find_map(|a| match a {
                Action::Route { id, revision, .. } => Some((*id, *revision)),
                _ => None,
            })
            .unwrap();
        let forwarded = engine
            .complete_route(
                id,
                revision,
                RouteDecision::Relay {
                    uri: "sip:100@asterisk.invalid".into(),
                },
                1,
            )
            .into_iter()
            .find_map(|a| match a {
                Action::Send { peer, bytes } if peer == target => {
                    Message::parse_datagram(&bytes, &ParseLimits::default()).ok()
                }
                _ => None,
            })
            .unwrap();
        let raw = String::from_utf8(forwarded.local_response(401, "Unauthorized").unwrap()).unwrap().replace("Content-Length: 0\r\n", "WWW-Authenticate: Digest realm=\"asterisk\", nonce=\"synthetic-nonce\", algorithm=MD5, qop=\"auth\"\r\nContent-Length: 0\r\n");
        let response = Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap();
        (engine, id, response, Endpoint::Udp(target))
    }

    #[test]
    fn challenged_call_uses_authorized_account_and_emits_ack_before_retry() {
        let (mut engine, id, response, endpoint) = active();
        let secrets = snapshot();
        let identity = identity();
        let binding = Binding {
            id,
            generation: 1,
            identity: &identity,
            sip_user: "alice",
            realm: "asterisk",
        };
        let actions = challenge(
            &mut engine,
            &secrets,
            binding,
            &response,
            endpoint,
            Timing { now: 2, wall: 1001 },
        )
        .unwrap();
        let sent: Vec<_> = actions
            .into_iter()
            .filter_map(|a| match a {
                Action::Send { bytes, .. } => {
                    Some(Message::parse_datagram(&bytes, &ParseLimits::default()).unwrap())
                }
                _ => None,
            })
            .collect();
        assert_eq!(sent.len(), 2);
        assert!(
            matches!(sent[0].start_line(), ksip_sip::StartLine::Request { method, .. } if method == "ACK")
        );
        assert!(
            matches!(sent[1].start_line(), ksip_sip::StartLine::Request { method, .. } if method == "INVITE")
        );
        assert_eq!(sent[0].transaction_fields().unwrap().cseq_number, 7);
        assert_eq!(sent[1].transaction_fields().unwrap().cseq_number, 8);
        let auth = sent[1].header_values("authorization").next().unwrap();
        assert!(auth.contains("username=\"alice.t1\""));
        assert!(!auth.contains("synthetic-password"));
        let duplicate = engine.receive(response, endpoint.peer(), 3);
        let resent: Vec<_> = duplicate
            .actions
            .into_iter()
            .filter_map(|action| match action {
                Action::Send { bytes, .. } => Some(bytes),
                _ => None,
            })
            .collect();
        assert_eq!(resent.len(), 1);
        assert!(resent[0].starts_with(b"ACK "));
    }

    #[test]
    fn identity_generation_and_endpoint_are_rechecked_before_any_effect() {
        let (mut engine, id, response, endpoint) = active();
        let secrets = snapshot();
        let mut identity = identity();
        identity.tenant = "other".into();
        let binding = Binding {
            id,
            generation: 1,
            identity: &identity,
            sip_user: "alice",
            realm: "asterisk",
        };
        assert!(matches!(
            challenge(
                &mut engine,
                &secrets,
                binding,
                &response,
                endpoint,
                Timing { now: 2, wall: 1001 }
            ),
            Err(Error::Denied)
        ));
        identity.tenant = "t1".into();
        let binding = Binding {
            id,
            generation: 2,
            identity: &identity,
            sip_user: "alice",
            realm: "asterisk",
        };
        assert!(matches!(
            challenge(
                &mut engine,
                &secrets,
                binding,
                &response,
                endpoint,
                Timing { now: 2, wall: 1001 }
            ),
            Err(Error::Unmatched)
        ));
        let binding = Binding {
            id,
            generation: 1,
            identity: &identity,
            sip_user: "alice",
            realm: "asterisk",
        };
        assert!(matches!(
            challenge(
                &mut engine,
                &secrets,
                binding,
                &response,
                endpoint,
                Timing { now: 2, wall: 1050 }
            ),
            Err(Error::Denied)
        ));
        let binding = Binding {
            id,
            generation: 1,
            identity: &identity,
            sip_user: "alice",
            realm: "asterisk",
        };
        assert!(matches!(
            challenge(
                &mut engine,
                &secrets,
                binding,
                &response,
                Endpoint::Udp("127.0.0.1:5063".parse().unwrap()),
                Timing { now: 2, wall: 1001 }
            ),
            Err(Error::Unmatched)
        ));
    }

    #[test]
    fn cancel_wins_before_challenge_installation() {
        let (mut engine, id, response, endpoint) = active();
        let cancel = Message::parse_datagram(
            b"CANCEL sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-test\r\nFrom: <sip:alice.t1@sip.lab.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: synthetic-call\r\nCSeq: 7 CANCEL\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n",
            &ParseLimits::default(),
        )
        .unwrap();
        engine.receive(cancel, "127.0.0.1:5061".parse().unwrap(), 2);
        let secrets = snapshot();
        let identity = identity();
        let binding = Binding {
            id,
            generation: 1,
            identity: &identity,
            sip_user: "alice",
            realm: "asterisk",
        };
        assert!(matches!(
            challenge(
                &mut engine,
                &secrets,
                binding,
                &response,
                endpoint,
                Timing { now: 3, wall: 1001 }
            ),
            Err(Error::Unmatched)
        ));
    }
}
