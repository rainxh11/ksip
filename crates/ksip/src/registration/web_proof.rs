//! Native proofs for pending calls between authenticated WebSocket flows.
use super::{Flow, Server};
use ksip_transaction::RegisteredAdmission;
use std::sync::Arc;

/// A registrar-owned snapshot. Private fields prevent guests from forging a proof.
#[derive(Clone)]
pub struct WebProof {
    source: Flow,
    destination: Flow,
    destination_uri: String,
    admission: RegisteredAdmission,
    source_revision: u64,
    destination_revision: u64,
}

impl WebProof {
    pub fn source(&self) -> &Flow {
        &self.source
    }
    pub fn destination(&self) -> &Flow {
        &self.destination
    }
    pub fn destination_uri(&self) -> &str {
        &self.destination_uri
    }
}

fn same_flow(a: &Flow, b: &Flow) -> bool {
    a.id == b.id && a.peer == b.peer && a.secure == b.secure && Arc::ptr_eq(&a.alive, &b.alive)
}

impl Server {
    /// Pin the authenticated caller and highest-priority eligible recipient.
    pub fn web_proof(
        &mut self,
        admission: &RegisteredAdmission,
        source: &Flow,
        now: u64,
    ) -> Option<WebProof> {
        if !self.flow_matches(source) {
            return None;
        }
        let caller = self
            .registrar
            .snapshot(now, &admission.source_aor, None)
            .ok()?;
        if !caller.bindings.iter().any(|entry| {
            entry.binding.uri == admission.source_contact
                && entry.metadata.flow_id == Some(source.id)
        }) {
            return None;
        }
        let recipient = self
            .registrar
            .snapshot(now, &admission.recipient_aor, Some("INVITE"))
            .ok()?;
        let (destination_uri, destination) = recipient.bindings.into_iter().find_map(|entry| {
            if entry.binding.q == 0 {
                return None;
            }
            let state = self.flows.get(&entry.metadata.flow_id?)?;
            let destination = &state.flow;
            if destination.id == source.id
                || destination.secure != source.secure
                || !self.flow_matches(destination)
            {
                return None;
            }
            Some((entry.binding.uri, destination.clone()))
        })?;
        Some(WebProof {
            source: source.clone(),
            destination,
            destination_uri,
            admission: admission.clone(),
            source_revision: caller.revision,
            destination_revision: recipient.revision,
        })
    }

    /// Reject changes while the guest ran, including refreshed or rebound ABA state.
    pub fn web_current(
        &mut self,
        proof: &WebProof,
        admission: &RegisteredAdmission,
        now: u64,
    ) -> bool {
        if &proof.admission != admission || !self.flow_matches(&proof.destination) {
            return false;
        }
        self.web_proof(admission, &proof.source, now)
            .is_some_and(|current| {
                current.source_revision == proof.source_revision
                    && current.destination_revision == proof.destination_revision
                    && current.destination_uri == proof.destination_uri
                    && same_flow(&current.source, &proof.source)
                    && same_flow(&current.destination, &proof.destination)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registration::{Changes, ContactMetadata, ContactUpdate, FlowState, Registration};
    use ksip_registrar::auth::{Authenticator, Credentials};
    use std::{
        collections::BTreeMap,
        num::NonZeroU64,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    fn setup() -> (Server, Flow, Flow, RegisteredAdmission) {
        let domain = "sip.lab.invalid";
        let ha1 = "0".repeat(64);
        let credentials = Credentials::parse(
            format!("alice:{domain}:{ha1}\nbob:{domain}:{ha1}\n").as_bytes(),
            domain,
        )
        .unwrap();
        let mut server = Server::new(domain.into(), credentials.clone(), 30).unwrap();
        let make = |id| Flow {
            id: NonZeroU64::new(id).unwrap(),
            peer: format!("127.0.0.1:{}", 5000 + id).parse().unwrap(),
            secure: true,
            alive: Arc::new(AtomicBool::new(true)),
        };
        let a = make(1);
        let b = make(2);
        for flow in [&a, &b] {
            server.flows.insert(
                flow.id,
                FlowState {
                    flow: flow.clone(),
                    auth: Authenticator::new(credentials.clone(), 30).unwrap(),
                    cache: Vec::new(),
                },
            );
        }
        let admission = RegisteredAdmission {
            source_aor: "sip:alice@sip.lab.invalid".into(),
            source_contact: "sip:alice@client.invalid;transport=wss".into(),
            recipient_aor: "sip:bob@sip.lab.invalid".into(),
        };
        bind(
            &mut server,
            &admission.source_aor,
            &admission.source_contact,
            &a,
            1,
            10,
            1000,
        );
        bind(
            &mut server,
            &admission.recipient_aor,
            "sip:bob@client.invalid;transport=wss",
            &b,
            1,
            10,
            1000,
        );
        (server, a, b, admission)
    }

    fn bind(
        server: &mut Server,
        aor: &str,
        uri: &str,
        flow: &Flow,
        cseq: u32,
        expires: u32,
        q: u16,
    ) {
        let registration = Registration {
            aor: aor.into(),
            call_id: format!("call-{aor}"),
            cseq,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: uri.into(),
                expires,
                q,
                flow: Some(flow.id.to_string()),
            }]),
        };
        let metadata = BTreeMap::from([(
            uri.into(),
            ContactMetadata {
                flow_id: Some(flow.id),
                received: Some(flow.peer),
                ..ContactMetadata::default()
            },
        )]);
        server
            .registrar
            .register_flow_with_metadata(0, aor, registration, metadata, |_| Ok::<_, ()>(()))
            .unwrap();
    }

    #[test]
    fn proof_checks_identity_revision_expiry_and_public_fields() {
        let (mut server, a, b, admission) = setup();
        let proof = server.web_proof(&admission, &a, 0).unwrap();
        assert!(server.web_current(&proof, &admission, 0));
        let mut altered = admission.clone();
        altered.source_contact = "sip:other@client.invalid;transport=wss".into();
        assert!(!server.web_current(&proof, &altered, 0));
        let mut forged = a.clone();
        forged.alive = Arc::new(AtomicBool::new(true));
        assert!(server.web_proof(&admission, &forged, 0).is_none());
        let mut altered_proof = proof.clone();
        altered_proof.destination_uri = "sip:redirect@client.invalid;transport=wss".into();
        assert!(!server.web_current(&altered_proof, &admission, 0));
        bind(
            &mut server,
            &admission.recipient_aor,
            "sip:bob@client.invalid;transport=wss",
            &b,
            2,
            10,
            1000,
        );
        assert!(!server.web_current(&proof, &admission, 0));
        let next = server.web_proof(&admission, &a, 0).unwrap();
        assert!(!server.web_current(&next, &admission, 10));
    }

    #[test]
    fn proof_rejects_dead_source_or_destination_and_insecure_recipient() {
        let (mut server, a, b, admission) = setup();
        let proof = server.web_proof(&admission, &a, 0).unwrap();
        b.alive.store(false, Ordering::Release);
        assert!(!server.web_current(&proof, &admission, 0));
        b.alive.store(true, Ordering::Release);
        a.alive.store(false, Ordering::Release);
        assert!(!server.web_current(&proof, &admission, 0));
        a.alive.store(true, Ordering::Release);
        server.flows.get_mut(&b.id).unwrap().flow.secure = false;
        assert!(server.web_proof(&admission, &a, 0).is_none());
    }
    #[test]
    fn proof_selects_highest_eligible_recipient_and_pins_it() {
        let (mut server, a, b, admission) = setup();
        bind(
            &mut server,
            &admission.recipient_aor,
            "sip:bob@client.invalid;transport=wss",
            &b,
            2,
            10,
            500,
        );
        let c = Flow {
            id: NonZeroU64::new(3).unwrap(),
            peer: "127.0.0.1:5003".parse().unwrap(),
            secure: true,
            alive: Arc::new(AtomicBool::new(true)),
        };
        server.flows.insert(
            c.id,
            FlowState {
                flow: c.clone(),
                auth: Authenticator::new(server.flow_credentials.clone(), 30).unwrap(),
                cache: Vec::new(),
            },
        );
        bind(
            &mut server,
            &admission.recipient_aor,
            "sip:bob@better.invalid;transport=wss",
            &c,
            3,
            10,
            900,
        );
        let proof = server.web_proof(&admission, &a, 0).unwrap();
        assert_eq!(proof.destination.id, c.id);
        c.alive.store(false, Ordering::Release);
        assert!(!server.web_current(&proof, &admission, 0));
        assert_eq!(
            server.web_proof(&admission, &a, 0).unwrap().destination.id,
            b.id
        );
    }
}
