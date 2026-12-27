//! Bounded, native REGISTER processing. No guest execution or relay occurs here.
mod web_proof;
use ksip_registrar::{
    Changes, CommittedRegistration, ContactMetadata, ContactUpdate, Error as RegistrarError,
    Limits, RegisterError as CommitError, Registrar, Registration,
    auth::{AuthError, Authenticator, Credentials, DigestFields},
};
use ksip_sip::{Message, ParseLimits, RegisterContact, RegisterError, StartLine};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
pub use web_proof::WebProof;

const CACHE_LIMIT: usize = 1024;
const CACHE_SECONDS: u64 = 32;
const MAX_REGISTER_DATAGRAM: usize = 8192;
const MAX_REGISTER_FLOWS: usize = 1024;
fn trace_retransmission(message: &Message) {
    ksip_observe::trace::Context::from_message(message)
        .emit("ksip.registrar.retransmission", Default::default());
}
enum PrepareError {
    InvalidResponse,
    Allocation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurableError;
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
/// Connection identity allocated by the native transport, never by a guest.
#[derive(Clone)]
pub struct Flow {
    pub id: NonZeroU64,
    pub peer: SocketAddr,
    pub secure: bool,
    pub alive: Arc<AtomicBool>,
}
pub struct FlowReply {
    pub response: Vec<u8>,
    /// Delivered once, outside the registrar owner; retransmissions have no event.
    pub event: Option<CommittedRegistration>,
}
/// Candidate state remains invisible until the matching durable acknowledgement.
pub struct DurableCandidate {
    registrar: Registrar,
    aor: String,
    required_uri: Option<String>,
    peer: SocketAddr,
    digest: [u8; 32],
}
pub struct ResolvedFlow {
    pub uri: String,
    pub id: NonZeroU64,
}
struct FlowState {
    flow: Flow,
    auth: Authenticator,
    cache: Vec<CachedFlow>,
}
struct CachedFlow {
    revision: Option<(String, u64)>,
    request_digest: [u8; 32],
    response: Vec<u8>,
    expires_at: u64,
}
/// Exclusive ownership serializes nonce use, binding commits and transaction cache updates.
pub struct Server {
    domain: String,
    nonce_ttl_seconds: u32,
    auth: Authenticator,
    flow_credentials: Credentials,
    flows: BTreeMap<NonZeroU64, FlowState>,
    registrar: Registrar,
    cache: Vec<Cached>,
    durable_udp: Option<Vec<(String, String)>>,
    received_udp: bool,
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
        let auth = Authenticator::new(credentials.clone(), nonce_ttl_seconds)
            .map_err(|_| "invalid registrar configuration")?;
        Ok(Self {
            domain,
            nonce_ttl_seconds,
            auth,
            flow_credentials: credentials,
            flows: BTreeMap::new(),
            registrar,
            cache: Vec::new(),
            durable_udp: None,
            received_udp: false,
        })
    }
    /// Enable only explicitly approved direct UDP contacts; this profile cannot
    /// be combined with connection-based registrations.
    pub fn enable_durable_udp(
        &mut self,
        allowed: Vec<(String, String)>,
    ) -> Result<(), &'static str> {
        if self.received_udp || allowed.is_empty() || allowed.len() > 512 {
            return Err("invalid durable contacts");
        }
        self.durable_udp = Some(allowed);
        Ok(())
    }
    /// Permit authenticated UDP clients to use their observed source tuple as
    /// an ephemeral received flow. Durable restoration cannot prove that flow.
    pub fn enable_received_udp(&mut self) -> Result<(), &'static str> {
        if self.durable_udp.is_some() || !self.flows.is_empty() {
            return Err("received UDP flow cannot be combined with other flow profiles");
        }
        self.received_udp = true;
        Ok(())
    }
    fn durable_allowed(&self, aor: &str, uri: &str) -> bool {
        self.durable_udp
            .as_ref()
            .is_some_and(|allowed| allowed.iter().any(|(a, c)| a == aor && c == uri))
    }
    fn direct_peer(uri: &str) -> Option<SocketAddr> {
        let (_, host) = uri.strip_prefix("sip:")?.rsplit_once('@')?;
        host.split(';').next()?.parse().ok()
    }
    /// Process against a candidate registrar, leaving committed state untouched.
    /// Caller must withhold a success reply and commit the candidate only after
    /// the storage worker durably acknowledges its exact snapshot.
    pub fn prepare_durable(
        &mut self,
        message: &Message,
        raw: &[u8],
        peer: SocketAddr,
        now: u64,
    ) -> Option<(Vec<u8>, Option<DurableCandidate>)> {
        let digest: [u8; 32] = Sha256::digest(raw).into();
        self.cache.retain(|item| item.expires_at > now);
        if let Some(cached) = self
            .cache
            .iter()
            .find(|item| item.peer == peer && item.request_digest == digest)
        {
            trace_retransmission(message);
            return Some((cached.response.clone(), None));
        }
        let original = self.registrar.clone();
        let response = self.handle(message, raw, peer, now);
        let candidate = std::mem::replace(&mut self.registrar, original);
        let response = response?;
        let mutation = if response.starts_with(b"SIP/2.0 200 ") {
            let fields = message.register_fields(&self.domain, peer).ok()?;
            let required_uri = match fields.contact {
                RegisterContact::Binding { uri, expires } if expires > 0 => Some(uri.to_owned()),
                _ => None,
            };
            Some(DurableCandidate {
                registrar: candidate,
                aor: format!("sip:{}@{}", fields.user, self.domain),
                required_uri,
                peer,
                digest,
            })
        } else {
            None
        };
        Some((response, mutation))
    }
    /// Rebuild expiry values at acknowledgement time before publishing state.
    pub fn commit_durable(
        &mut self,
        mut candidate: DurableCandidate,
        response: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, DurableError> {
        let bindings = candidate
            .registrar
            .lookup(now, &candidate.aor)
            .map_err(|_| DurableError)?;
        if candidate
            .required_uri
            .as_ref()
            .is_some_and(|uri| !bindings.iter().any(|binding| &binding.uri == uri))
        {
            return Err(DurableError);
        }
        let parsed =
            Message::parse_datagram(response, &ParseLimits::default()).map_err(|_| DurableError)?;
        let StartLine::Response {
            status: 200,
            reason,
        } = parsed.start_line()
        else {
            return Err(DurableError);
        };
        let mut rendered = format!("SIP/2.0 200 {reason}\r\n");
        for (name, value) in parsed.headers() {
            if name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m") {
                continue;
            }
            rendered.push_str(name);
            rendered.push_str(": ");
            rendered.push_str(value);
            rendered.push_str("\r\n");
        }
        for binding in &bindings {
            rendered.push_str(&format!(
                "Contact: <{}>;expires={}\r\n",
                binding.uri,
                binding.expires_at - now
            ));
        }
        rendered.push_str("\r\n");
        let response = rendered.into_bytes();
        Message::parse_datagram(&response, &ParseLimits::default()).map_err(|_| DurableError)?;
        let cache = self
            .cache
            .iter_mut()
            .find(|item| item.peer == candidate.peer && item.request_digest == candidate.digest)
            .ok_or(DurableError)?;
        cache.response = response.clone();
        let retention = bindings
            .iter()
            .map(|b| b.expires_at - now)
            .min()
            .unwrap_or(CACHE_SECONDS)
            .min(CACHE_SECONDS);
        cache.expires_at = now.saturating_add(retention);
        self.registrar = candidate.registrar;
        Ok(response)
    }
    pub fn encode_durable(
        &self,
        candidate: &DurableCandidate,
        now: u64,
        wall: u64,
        generation: u64,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, DurableError> {
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        let stats = candidate
            .registrar
            .write_snapshot(now, wall, generation, &mut *bytes, |aor, uri| {
                self.durable_allowed(aor, uri)
            })
            .map_err(|_| DurableError)?;
        if stats.skipped != 0 {
            return Err(DurableError);
        }
        Ok(bytes)
    }
    pub fn recover_durable(
        &mut self,
        bytes: &[u8],
        now: u64,
        wall: u64,
        generation: u64,
    ) -> Result<(), DurableError> {
        let allowed = self.durable_udp.as_ref().ok_or(DurableError)?;
        self.registrar
            .restore_snapshot(now, wall, generation, bytes, |aor, uri| {
                allowed.iter().any(|(a, c)| a == aor && c == uri)
            })
            .map_err(|_| DurableError)?;
        Ok(())
    }
    /// Remove all bindings and authentication state for a closed connection.
    pub fn disconnect_flow(
        &mut self,
        id: NonZeroU64,
        now: u64,
    ) -> Result<Vec<CommittedRegistration>, RegistrarError> {
        let events = self.registrar.invalidate_flow(now, id)?;
        self.flows.remove(&id);
        Ok(events)
    }
    /// A source can exercise a binding only while its exact native flow is alive.
    pub fn source_active_flow(&mut self, aor: &str, contact: &str, flow: &Flow, now: u64) -> bool {
        if !self.flow_matches(flow) {
            return false;
        }
        self.registrar
            .snapshot(now, aor, None)
            .is_ok_and(|snapshot| {
                snapshot
                    .bindings
                    .iter()
                    .any(|b| b.binding.uri == contact && b.metadata.flow_id == Some(flow.id))
            })
    }
    fn flow_matches(&self, flow: &Flow) -> bool {
        flow.alive.load(Ordering::Acquire)
            && self.flows.get(&flow.id).is_some_and(|state| {
                state.flow.peer == flow.peer
                    && state.flow.secure == flow.secure
                    && Arc::ptr_eq(&state.flow.alive, &flow.alive)
                    && state.flow.alive.load(Ordering::Acquire)
            })
    }
    /// Resolve an INVITE only to eligible live WS/WSS bindings.
    pub fn resolve_flow(&mut self, aor: &str, now: u64) -> Option<ResolvedFlow> {
        let snapshot = self.registrar.snapshot(now, aor, Some("INVITE")).ok()?;
        snapshot.bindings.into_iter().find_map(|binding| {
            let id = binding.metadata.flow_id?;
            let state = self.flows.get(&id)?;
            state
                .flow
                .alive
                .load(Ordering::Acquire)
                .then_some(ResolvedFlow {
                    uri: binding.binding.uri,
                    id,
                })
        })
    }

    /// Authenticate and commit a local REGISTER on one native WS/WSS connection.
    /// The caller must serialize access and recheck liveness before sending.
    pub fn handle_flow(
        &mut self,
        message: &Message,
        raw: &[u8],
        flow: &Flow,
        now: u64,
    ) -> Option<FlowReply> {
        let reply = |response| {
            Some(FlowReply {
                response,
                event: None,
            })
        };
        if self.received_udp
            || !flow.alive.load(Ordering::Acquire)
            || raw.len() > MAX_REGISTER_DATAGRAM
            || Message::parse_datagram(raw, &ParseLimits::default())
                .ok()
                .as_ref()
                != Some(message)
        {
            return None;
        }
        let fields = match message.register_fields_websocket(&self.domain, flow.secure) {
            Ok(fields) => fields,
            Err(RegisterError::Malformed) => return None,
            Err(RegisterError::Unauthorized) => return reply(local(message, 403, "Forbidden")?),
        };
        // Wildcard removes other devices as well, which is not authorized by a flow.
        if matches!(fields.contact, RegisterContact::Wildcard) {
            return reply(local(message, 403, "Forbidden")?);
        }
        for state in self.flows.values_mut() {
            state.cache.retain(|item| item.expires_at > now);
        }
        let cached_count: usize = self.flows.values().map(|state| state.cache.len()).sum();
        if !self.flows.contains_key(&flow.id) {
            if self.flows.len() >= MAX_REGISTER_FLOWS {
                return reply(local(message, 503, "Service Unavailable")?);
            }
            let auth =
                Authenticator::new(self.flow_credentials.clone(), self.nonce_ttl_seconds).ok()?;
            self.flows.insert(
                flow.id,
                FlowState {
                    flow: flow.clone(),
                    auth,
                    cache: Vec::new(),
                },
            );
        }
        if !self.flow_matches(flow) {
            return None;
        }
        let request_digest: [u8; 32] = Sha256::digest(raw).into();
        let cached = self
            .flows
            .get(&flow.id)?
            .cache
            .iter()
            .find(|c| c.request_digest == request_digest)
            .map(|c| (c.response.clone(), c.revision.clone()));
        if let Some((response, revision)) = cached {
            let valid = revision.as_ref().is_none_or(|(aor, revision)| {
                self.registrar
                    .snapshot(now, aor, None)
                    .is_ok_and(|snapshot| snapshot.revision == *revision)
            });
            if valid {
                trace_retransmission(message);
                return flow.alive.load(Ordering::Acquire).then_some(FlowReply {
                    response,
                    event: None,
                });
            }
            self.flows
                .get_mut(&flow.id)?
                .cache
                .retain(|c| c.request_digest != request_digest);
        }
        let state = self.flows.get_mut(&flow.id)?;
        if cached_count >= CACHE_LIMIT || state.cache.try_reserve(1).is_err() {
            return reply(local(message, 503, "Service Unavailable")?);
        }
        let Some(authorization) = fields.authorization else {
            let response = match state.auth.challenge(now, flow.peer, fields.user) {
                Ok(challenge) => message
                    .register_challenge(&challenge.realm, &challenge.nonce)
                    .ok()?,
                Err(AuthError::Unauthorized) => return reply(local(message, 403, "Forbidden")?),
                Err(_) => return reply(local(message, 503, "Service Unavailable")?),
            };
            if !flow.alive.load(Ordering::Acquire) {
                return None;
            }
            state.cache.push(CachedFlow {
                revision: None,
                request_digest,
                response: response.clone(),
                expires_at: now
                    .saturating_add(u64::from(self.nonce_ttl_seconds).min(CACHE_SECONDS)),
            });
            return reply(response);
        };
        let digest = match DigestFields::parse(authorization) {
            Ok(fields) => fields,
            Err(_) => return reply(local(message, 403, "Forbidden")?),
        };
        let StartLine::Request { uri, .. } = message.start_line() else {
            return None;
        };
        let principal =
            match state
                .auth
                .verify(now, flow.peer, fields.user, "REGISTER", uri, digest)
            {
                Ok(principal) => principal,
                Err(_) => return reply(local(message, 403, "Forbidden")?),
            };
        let snapshot = self.registrar.snapshot(now, &principal, None).ok()?;
        let outbound = fields
            .outbound
            .map(|value| (value.instance.to_ascii_lowercase(), value.reg_id));
        let mut metadata = BTreeMap::new();
        let changes = match fields.contact {
            RegisterContact::Query => Changes::Contacts(Vec::new()),
            RegisterContact::Wildcard => return None,
            RegisterContact::Binding { uri, expires } => {
                for existing in &snapshot.bindings {
                    let same_tuple = outbound.as_ref().is_some_and(|(instance, reg_id)| {
                        existing.metadata.outbound_instance.as_ref() == Some(instance)
                            && existing.metadata.outbound_reg_id == Some(*reg_id)
                    });
                    let existing_outbound = existing.metadata.outbound_instance.is_some()
                        && existing.metadata.outbound_reg_id.is_some();
                    if same_tuple && existing.metadata.flow_id != Some(flow.id) {
                        // Removal must originate on the currently owning connection. A
                        // secure registration cannot be rebound to an insecure flow.
                        if expires == 0
                            || (!flow.secure
                                && existing
                                    .metadata
                                    .flow_id
                                    .and_then(|id| self.flows.get(&id))
                                    .is_some_and(|state| state.flow.secure))
                        {
                            return reply(local(message, 403, "Forbidden")?);
                        }
                    }
                    if existing.binding.uri == uri {
                        if outbound.is_none() {
                            if existing_outbound || existing.metadata.flow_id != Some(flow.id) {
                                return reply(local(message, 403, "Forbidden")?);
                            }
                        } else if !existing_outbound {
                            return reply(local(message, 403, "Forbidden")?);
                        }
                    }
                }
                metadata.insert(
                    uri.to_owned(),
                    ContactMetadata {
                        flow_id: Some(flow.id),
                        received: Some(flow.peer),
                        outbound_instance: outbound.as_ref().map(|(instance, _)| instance.clone()),
                        outbound_reg_id: outbound.as_ref().map(|(_, reg_id)| *reg_id),
                        methods: fields
                            .methods
                            .into_iter()
                            .flat_map(|list| list.split(','))
                            .map(|m| m.trim().to_owned())
                            .collect(),
                        ..ContactMetadata::default()
                    },
                );
                Changes::Contacts(vec![ContactUpdate {
                    uri: uri.to_owned(),
                    expires,
                    q: fields.q,
                    flow: Some(flow.id.to_string()),
                }])
            }
        };
        let registration = Registration {
            aor: principal.clone(),
            call_id: fields.call_id.to_owned(),
            cseq: fields.cseq,
            updates: changes,
        };
        let prepared = self.registrar.register_flow_with_metadata(
            now,
            &principal,
            registration,
            metadata,
            |bindings| {
                if !flow.alive.load(Ordering::Acquire) {
                    return Err(PrepareError::InvalidResponse);
                }
                let contacts: Vec<_> = bindings
                    .iter()
                    .filter(|b| b.metadata.flow_id == Some(flow.id))
                    .map(|b| {
                        let tuple = b
                            .metadata
                            .outbound_instance
                            .as_deref()
                            .zip(b.metadata.outbound_reg_id)
                            .map(|(instance, reg_id)| ksip_sip::Outbound { instance, reg_id });
                        (
                            b.binding.uri.as_str(),
                            b.binding
                                .expires_at
                                .saturating_sub(now)
                                .min(u64::from(u32::MAX)) as u32,
                            tuple,
                        )
                    })
                    .collect();
                let response = message
                    .register_flow_ok(
                        &contacts,
                        fields.outbound.is_some() && fields.supports_outbound,
                    )
                    .map_err(|_| PrepareError::InvalidResponse)?;
                let mut saved = Vec::new();
                saved
                    .try_reserve_exact(response.len())
                    .map_err(|_| PrepareError::Allocation)?;
                saved.extend_from_slice(&response);
                Ok((response, saved))
            },
        );
        let ((response, saved), event) = match prepared {
            Ok(value) => value,
            Err(CommitError::Registrar(RegistrarError::StaleSequence)) => {
                return reply(local(message, 500, "Server Internal Error")?);
            }
            Err(CommitError::Registrar(
                RegistrarError::Unauthorized | RegistrarError::InvalidIdentity,
            )) => return reply(local(message, 403, "Forbidden")?),
            Err(_) => return reply(local(message, 503, "Service Unavailable")?),
        };
        if !flow.alive.load(Ordering::Acquire) {
            self.disconnect_flow(flow.id, now).ok()?;
            return None;
        }
        let retention = match fields.contact {
            RegisterContact::Binding { expires, .. } if expires > 0 => {
                CACHE_SECONDS.min(u64::from(expires))
            }
            _ => CACHE_SECONDS,
        };
        let committed = self.registrar.snapshot(now, &principal, None).ok()?;
        let cache_until = committed
            .bindings
            .iter()
            .filter(|binding| binding.metadata.flow_id == Some(flow.id))
            .map(|binding| binding.binding.expires_at)
            .min()
            .unwrap_or(u64::MAX)
            .min(now.saturating_add(retention));
        self.flows.get_mut(&flow.id)?.cache.push(CachedFlow {
            revision: Some((principal, committed.revision)),
            request_digest,
            response: saved,
            expires_at: cache_until,
        });
        Some(FlowReply { response, event })
    }
    /// Desk subscriptions attach to one committed received UDP binding and domain.
    /// The target may be offline but must be a known identity in that same registrar.
    pub(crate) fn subscription_revision(
        &mut self,
        source: &str,
        contact: &str,
        peer: SocketAddr,
        target: &str,
        now: u64,
    ) -> Option<u64> {
        if !self.received_udp {
            return None;
        }
        self.registrar.snapshot(now, target, None).ok()?;
        let snapshot = self.registrar.snapshot(now, source, None).ok()?;
        snapshot
            .bindings
            .iter()
            .any(|entry| {
                entry.binding.uri == contact
                    && entry
                        .binding
                        .flow
                        .as_deref()
                        .and_then(|s| s.parse::<SocketAddr>().ok())
                        == Some(peer)
            })
            .then_some(snapshot.revision)
    }

    /// Check that an authenticated registration still contains this exact source flow.
    pub fn source_active(&mut self, aor: &str, contact: &str, peer: SocketAddr, now: u64) -> bool {
        let direct = self.durable_allowed(aor, contact) && Self::direct_peer(contact) == Some(peer);
        self.registrar.lookup(now, aor).is_ok_and(|bindings| {
            bindings.iter().any(|binding| {
                binding.uri == contact
                    && (binding
                        .flow
                        .as_deref()
                        .and_then(|flow| flow.parse::<SocketAddr>().ok())
                        == Some(peer)
                        || (binding.flow.is_none() && direct))
            })
        })
    }
    /// Read committed authenticated UDP bindings for the guarded owner bridge.
    /// No Contact-provided address is accepted as an observed peer.
    #[cfg(target_os = "linux")]
    pub fn cluster_snapshot(
        &mut self,
        aor: &str,
        now: u64,
    ) -> Result<(u64, Vec<crate::cluster::publisher::Binding>), &'static str> {
        if self.received_udp || self.durable_udp.is_some() || !self.flows.is_empty() {
            return Err("cluster requires strict volatile authenticated UDP");
        }
        let snapshot = self
            .registrar
            .snapshot(now, aor, None)
            .map_err(|_| "invalid cluster scope")?;
        let mut bindings = Vec::with_capacity(snapshot.bindings.len());
        for item in snapshot.bindings {
            let peer = item
                .binding
                .flow
                .as_deref()
                .and_then(|flow| flow.parse().ok())
                .ok_or("unproven cluster flow")?;
            bindings.push(crate::cluster::publisher::Binding {
                uri: item.binding.uri,
                peer,
                expires_at: item.binding.expires_at,
            });
        }
        Ok((snapshot.revision, bindings))
    }
    /// Exact native revision and observed tuple recheck for owner-side delivery.
    #[cfg(target_os = "linux")]
    pub fn cluster_recheck(
        &mut self,
        aor: &str,
        contact: &str,
        peer: SocketAddr,
        revision: u64,
        now: u64,
    ) -> bool {
        if self.received_udp || self.durable_udp.is_some() || !self.flows.is_empty() {
            return false;
        }
        self.registrar
            .recheck(now, aor, revision, None)
            .is_ok_and(|snapshot| {
                snapshot.bindings.iter().any(|b| {
                    b.binding.uri == contact
                        && b.binding
                            .flow
                            .as_deref()
                            .and_then(|flow| flow.parse::<SocketAddr>().ok())
                            == Some(peer)
                })
            })
    }
    /// Resolve the highest-priority live host-validated flow for a local AoR.
    pub fn resolve(&mut self, aor: &str, now: u64) -> Option<Resolved> {
        let allowed = self.durable_udp.clone();
        self.registrar
            .lookup(now, aor)
            .ok()?
            .into_iter()
            .find_map(|binding| {
                let peer = match binding.flow.as_deref() {
                    Some(flow) => flow.parse::<SocketAddr>().ok()?,
                    None if allowed.as_ref().is_some_and(|items| {
                        items.iter().any(|(a, uri)| a == aor && uri == &binding.uri)
                    }) =>
                    {
                        Self::direct_peer(&binding.uri)?
                    }
                    None => return None,
                };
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
    /// Snapshot both authenticated bindings for one pending received-flow
    /// transaction. The native transaction stores this proof and rejects any
    /// later rebind, refresh, expiry, generation change, or ABA revision.
    pub fn received_udp_proof(
        &mut self,
        source_aor: &str,
        source_contact: &str,
        source_peer: SocketAddr,
        recipient_aor: &str,
        generation: u64,
        now: u64,
    ) -> Option<ksip_transaction::ReceivedUdpProof> {
        if !self.received_udp || self.durable_udp.is_some() {
            return None;
        }
        let source = self.registrar.snapshot(now, source_aor, None).ok()?;
        if !source.bindings.iter().any(|entry| {
            entry.binding.uri == source_contact
                && entry
                    .binding
                    .flow
                    .as_deref()
                    .and_then(|f| f.parse::<SocketAddr>().ok())
                    == Some(source_peer)
        }) {
            return None;
        }
        let destination = self.registrar.snapshot(now, recipient_aor, None).ok()?;
        let binding = destination.bindings.into_iter().find_map(|entry| {
            let peer = entry.binding.flow.as_deref()?.parse::<SocketAddr>().ok()?;
            Some((entry.binding.uri, peer))
        })?;
        Some(ksip_transaction::ReceivedUdpProof::from_host_verified(
            ksip_transaction::RegisteredAdmission {
                source_aor: source_aor.to_owned(),
                source_contact: source_contact.to_owned(),
                recipient_aor: recipient_aor.to_owned(),
            },
            source_peer,
            source.revision,
            binding.0,
            binding.1,
            destination.revision,
            generation,
        ))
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
        let response = self.handle_inner(message, raw, peer, now)?;
        if !self.received_udp {
            return Some(response);
        }
        let response = message.response_to_received_udp(&response, peer).ok()?;
        // Do not amplify any datagram, even a spoofed unauthenticated request.
        (response.len() <= raw.len()).then_some(response)
    }
    fn handle_inner(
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
        if let Some(index) = self
            .cache
            .iter()
            .position(|entry| entry.peer == peer && entry.request_digest == request_digest)
        {
            if self.received_udp && self.cache[index].response.starts_with(b"SIP/2.0 200 ") {
                let fields = message.register_fields_received(&self.domain, peer).ok()?;
                if let RegisterContact::Binding { uri, expires } = fields.contact
                    && expires > 0
                    && !self.source_active(
                        &format!("sip:{}@{}", fields.user, self.domain),
                        uri,
                        peer,
                        now,
                    )
                {
                    self.cache.remove(index);
                    return local(message, 403, "Forbidden");
                }
            }
            trace_retransmission(message);
            return Some(self.cache[index].response.clone());
        }
        let fields = match if self.received_udp {
            message.register_fields_received(&self.domain, peer)
        } else {
            message.register_fields(&self.domain, peer)
        } {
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
                    if self.received_udp
                        && message
                            .response_to_received_udp(&response, peer)
                            .ok()?
                            .len()
                            > raw.len()
                    {
                        return None;
                    }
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
            RegisterContact::Binding { uri, expires } => {
                if self.durable_udp.is_some()
                    && (!self.durable_allowed(&principal, uri)
                        || Self::direct_peer(uri) != Some(peer))
                {
                    return local(message, 403, "Forbidden");
                }
                Changes::Contacts(vec![ContactUpdate {
                    uri: uri.to_owned(),
                    expires,
                    q: 1000,
                    flow: self.durable_udp.is_none().then(|| peer.to_string()),
                }])
            }
        };
        let registration = Registration {
            aor: principal.clone(),
            call_id: fields.call_id.to_owned(),
            cseq: fields.cseq,
            updates: changes,
        };
        // Stage only this AoR and construct the response before committing it.
        let bounded_response = self.received_udp;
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
                if bounded_response
                    && message
                        .response_to_received_udp(&response, peer)
                        .map_err(|_| PrepareError::InvalidResponse)?
                        .len()
                        > raw.len()
                {
                    return Err(PrepareError::InvalidResponse);
                }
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
    fn flow(id: u64, secure: bool) -> Flow {
        Flow {
            id: NonZeroU64::new(id).unwrap(),
            peer: "127.0.0.1:5061".parse().unwrap(),
            secure,
            alive: Arc::new(AtomicBool::new(true)),
        }
    }
    fn ws_request(
        seq: u32,
        branch: &str,
        contact: &str,
        auth: Option<&str>,
        secure: bool,
    ) -> Vec<u8> {
        String::from_utf8(request(seq, branch, contact, auth))
            .unwrap()
            .replace(
                "SIP/2.0/UDP",
                if secure { "SIP/2.0/WSS" } else { "SIP/2.0/WS" },
            )
            .into_bytes()
    }
    fn send_flow(server: &mut Server, raw: &[u8], flow: &Flow, now: u64) -> Option<FlowReply> {
        let message = Message::parse_datagram(raw, &ParseLimits::default()).unwrap();
        server.handle_flow(&message, raw, flow, now)
    }
    #[test]
    fn websocket_contact_rejects_ambiguous_and_unsafe_forms() {
        for contact in [
            "Contact: <sip:x@client.invalid;transport=udp>;expires=60\r\n",
            "Contact: <sip:x@client.invalid;transport=ws>;expires=60;expires=60\r\n",
            "Contact: <sip:x@client.invalid;transport=ws>;+sip.instance=\"\r\n",
            "Contact: <sip:x@client.invalid?subject=evil>;expires=60\r\n",
            "Contact: <sip:x@client.invalid;transport=ws>;q=0.5001\r\n",
            "Contact: <sip:x@client.invalid;transport=ws>;q=0.5;Q=1\r\n",
            "Contact: <sip:x@client.invalid;transport=ws>;methods=INVITE,MESSAGE\r\n",
            "Contact: <sip:x@client.invalid;transport=ws>;methods=INVITE;Methods=BYE\r\n",
        ] {
            let raw = ws_request(1, "bad", contact, None, false);
            let message = Message::parse_datagram(&raw, &ParseLimits::default()).unwrap();
            assert!(
                message
                    .register_fields_websocket("sip.lab.invalid", false)
                    .is_err()
            );
        }
    }
    #[test]
    fn websocket_contact_can_authenticate_without_accepting_invites() {
        let domain = "sip.lab.invalid";
        let credentials = Credentials::parse(
            format!(
                "alice:{domain}:{}\n",
                hash("alice:sip.lab.invalid:synthetic-password")
            )
            .as_bytes(),
            domain,
        )
        .unwrap();
        let mut server = Server::new(domain.into(), credentials, 30).unwrap();
        let connection = flow(6, true);
        let contact = "Contact: <sip:random@client.invalid;transport=wss>;q=0.035;methods=\"OPTIONS, MESSAGE\";expires=60\r\n";
        let challenge = send_flow(
            &mut server,
            &ws_request(1, "pref-c", contact, None, true),
            &connection,
            0,
        )
        .unwrap();
        let authorized = ws_request(
            2,
            "pref-r",
            contact,
            Some(&authorization(&nonce(&challenge.response), None)),
            true,
        );
        let response = send_flow(&mut server, &authorized, &connection, 1).unwrap();
        assert!(response.response.starts_with(b"SIP/2.0 200 "));
        let aor = "sip:alice@sip.lab.invalid";
        let snapshot = server.registrar.snapshot(1, aor, Some("MESSAGE")).unwrap();
        assert_eq!(snapshot.bindings.len(), 1);
        assert_eq!(snapshot.bindings[0].binding.q, 35);
        assert!(server.resolve_flow(aor, 1).is_none());
        assert!(server.source_active_flow(
            aor,
            "sip:random@client.invalid;transport=wss",
            &connection,
            1
        ));
    }
    #[test]
    fn websocket_short_binding_expiry_does_not_replay_cached_success() {
        let credentials = Credentials::parse(
            format!(
                "alice:sip.lab.invalid:{}\n",
                hash("alice:sip.lab.invalid:synthetic-password")
            )
            .as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let connection = flow(6, false);
        let contact = "Contact: <sip:random@client.invalid;transport=ws>;expires=1\r\n";
        let challenge = send_flow(
            &mut server,
            &ws_request(1, "short-c", contact, None, false),
            &connection,
            0,
        )
        .unwrap();
        let authorized = ws_request(
            2,
            "short-r",
            contact,
            Some(&authorization(&nonce(&challenge.response), None)),
            false,
        );
        assert!(
            send_flow(&mut server, &authorized, &connection, 0)
                .unwrap()
                .response
                .starts_with(b"SIP/2.0 200 ")
        );
        assert!(
            server
                .resolve_flow("sip:alice@sip.lab.invalid", 1)
                .is_none()
        );
        assert!(
            send_flow(&mut server, &authorized, &connection, 1)
                .unwrap()
                .response
                .starts_with(b"SIP/2.0 403 ")
        );
    }
    #[test]
    fn websocket_auth_is_scoped_to_connection_and_disconnect_invalidates() {
        let credentials = Credentials::parse(
            format!(
                "alice:sip.lab.invalid:{}\n",
                hash("alice:sip.lab.invalid:synthetic-password")
            )
            .as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let a = flow(1, false);
        let b = flow(2, false);
        let contact = "Contact: <sip:browser@client.invalid;transport=ws>;expires=60\r\n";
        let challenge = ws_request(1, "challenge-ws", contact, None, false);
        let first = send_flow(&mut server, &challenge, &a, 0).unwrap();
        assert!(first.response.starts_with(b"SIP/2.0 401 "));
        assert_eq!(
            first.response,
            send_flow(&mut server, &challenge, &a, 0).unwrap().response
        );
        let authorized = ws_request(
            2,
            "auth-ws",
            contact,
            Some(&authorization(&nonce(&first.response), None)),
            false,
        );
        assert!(
            send_flow(&mut server, &authorized, &b, 1)
                .unwrap()
                .response
                .starts_with(b"SIP/2.0 403 ")
        );
        let success = send_flow(&mut server, &authorized, &a, 1).unwrap();
        assert!(success.response.starts_with(b"SIP/2.0 200 "));
        assert!(success.event.is_some());
        assert!(
            send_flow(&mut server, &authorized, &a, 1)
                .unwrap()
                .event
                .is_none()
        );
        assert!(server.source_active_flow(
            "sip:alice@sip.lab.invalid",
            "sip:browser@client.invalid;transport=ws",
            &a,
            1
        ));
        assert!(!server.source_active_flow(
            "sip:alice@sip.lab.invalid",
            "sip:browser@client.invalid;transport=ws",
            &b,
            1
        ));
        assert!(server.resolve("sip:alice@sip.lab.invalid", 1).is_none());
        assert_eq!(
            server
                .resolve_flow("sip:alice@sip.lab.invalid", 1)
                .unwrap()
                .id,
            a.id
        );
        a.alive.store(false, Ordering::Release);
        assert!(send_flow(&mut server, &authorized, &a, 2).is_none());
        assert!(
            server
                .resolve_flow("sip:alice@sip.lab.invalid", 2)
                .is_none()
        );
        assert_eq!(server.disconnect_flow(a.id, 2).unwrap().len(), 1);
        assert!(
            server
                .resolve_flow("sip:alice@sip.lab.invalid", 2)
                .is_none()
        );
    }
    #[test]
    fn secure_contact_forms_and_cross_flow_binding_protection() {
        secure_contact(false);
    }
    #[test]
    fn secure_outbound_replacement_on_authenticated_flow() {
        secure_contact(true);
    }
    fn secure_contact(outbound: bool) {
        let credentials = Credentials::parse(
            format!(
                "alice:sip.lab.invalid:{}\n",
                hash("alice:sip.lab.invalid:synthetic-password")
            )
            .as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let a = flow(3, true);
        let b = flow(4, true);
        let contact = if outbound {
            "Contact: <sips:random@client.invalid;transport=wss>;+sip.instance=\"<urn:uuid:01234567-89ab-cdef-0123-456789abcdef>\";reg-id=1;expires=60\r\n"
        } else {
            "Contact: <sips:random@client.invalid;transport=wss>;+sip.instance=\"<urn:uuid:test>\";reg-id=1;expires=60\r\n"
        };
        for (index, current) in [&a, &b].into_iter().enumerate() {
            let n = send_flow(
                &mut server,
                &ws_request(
                    1,
                    if index == 0 { "a-c" } else { "b-c" },
                    contact,
                    None,
                    true,
                ),
                current,
                index as u64,
            )
            .unwrap();
            assert!(n.response.starts_with(b"SIP/2.0 401 "));
            let response = send_flow(
                &mut server,
                &ws_request(
                    if index == 0 || !outbound { 2 } else { 3 },
                    if index == 0 { "a-r" } else { "b-r" },
                    contact,
                    Some(&authorization(&nonce(&n.response), None)),
                    true,
                ),
                current,
                index as u64,
            )
            .unwrap();
            assert!(response.response.starts_with(if index == 0 || outbound {
                b"SIP/2.0 200 "
            } else {
                b"SIP/2.0 403 "
            }));
        }
        assert_eq!(
            server
                .resolve_flow("sip:alice@sip.lab.invalid", 1)
                .unwrap()
                .id,
            if outbound { b.id } else { a.id }
        );
        let insecure = flow(5, false);
        assert!(
            send_flow(
                &mut server,
                &ws_request(1, "bad", contact, None, false),
                &insecure,
                2
            )
            .is_none()
        );
        let impersonator = Flow {
            id: a.id,
            peer: a.peer,
            secure: true,
            alive: Arc::new(AtomicBool::new(true)),
        };
        assert!(
            send_flow(
                &mut server,
                &ws_request(3, "fake", contact, None, true),
                &impersonator,
                2
            )
            .is_none()
        );
    }
    #[test]
    fn outbound_rebind_scopes_responses_and_rejects_stale_owner() {
        let credentials = Credentials::parse(
            format!(
                "alice:sip.lab.invalid:{}\n",
                hash("alice:sip.lab.invalid:synthetic-password")
            )
            .as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        let a = flow(20, true);
        let b = flow(21, true);
        let c = flow(22, true);
        let instance = "urn:uuid:01234567-89ab-cdef-0123-456789abcdef";
        let contact = |uri: &str, id: u32, expires: u32| {
            format!(
                "Contact: <{uri}>;+sip.instance=\"<{instance}>\";reg-id={id};expires={expires}\r\nSupported: outbound\r\n"
            )
        };
        let register =
            |server: &mut Server, flow: &Flow, seq: u32, branch: &str, contact: &str, now: u64| {
                let challenge = send_flow(
                    server,
                    &ws_request(seq, &format!("{branch}-c"), contact, None, true),
                    flow,
                    now,
                )
                .unwrap();
                assert!(challenge.response.starts_with(b"SIP/2.0 401 "));
                let packet = ws_request(
                    seq + 1,
                    branch,
                    contact,
                    Some(&authorization(&nonce(&challenge.response), None)),
                    true,
                );
                let response = send_flow(server, &packet, flow, now).unwrap();
                (packet, response)
            };
        let uri = "sip:client@same.invalid;transport=wss";
        let other = "sip:client@rebound.invalid;transport=wss";
        let (old, first) = register(&mut server, &a, 1, "out-a", &contact(uri, 1, 60), 0);
        assert!(first.response.starts_with(b"SIP/2.0 200 "));
        assert!(first.event.is_some());
        let (_, second) = register(&mut server, &b, 3, "out-b", &contact(uri, 2, 60), 1);
        assert!(second.response.starts_with(b"SIP/2.0 200 "));
        let snapshot = server
            .registrar
            .snapshot(1, "sip:alice@sip.lab.invalid", None)
            .unwrap();
        assert_eq!(snapshot.bindings.len(), 2);
        assert!(String::from_utf8_lossy(&second.response).contains("reg-id=2"));
        assert!(!String::from_utf8_lossy(&second.response).contains("reg-id=1"));
        let (_, rebound) = register(&mut server, &c, 5, "out-c", &contact(other, 1, 60), 2);
        assert!(rebound.response.starts_with(b"SIP/2.0 200 "));
        assert!(rebound.event.is_some());
        assert!(!server.source_active_flow("sip:alice@sip.lab.invalid", uri, &a, 2));
        assert!(server.source_active_flow("sip:alice@sip.lab.invalid", uri, &b, 2));
        assert!(server.source_active_flow("sip:alice@sip.lab.invalid", other, &c, 2));
        assert!(
            send_flow(&mut server, &old, &a, 2)
                .unwrap()
                .response
                .starts_with(b"SIP/2.0 403 ")
        );
        let (_, stale_remove) =
            register(&mut server, &a, 7, "out-remove", &contact(other, 1, 0), 3);
        assert!(stale_remove.response.starts_with(b"SIP/2.0 403 "));
        assert!(stale_remove.event.is_none());
        assert!(server.disconnect_flow(a.id, 3).unwrap().is_empty());
        assert!(server.source_active_flow("sip:alice@sip.lab.invalid", other, &c, 3));
    }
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
    fn durable_candidate_is_hidden_until_commit_and_recovery_preserves_source_scope() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let uri = "sip:alice@127.0.0.1:5061";
        let aor = "sip:alice@sip.lab.invalid";
        let credentials = || {
            Credentials::parse(
                format!(
                    "alice:sip.lab.invalid:{}\n",
                    hash("alice:sip.lab.invalid:synthetic-password")
                )
                .as_bytes(),
                "sip.lab.invalid",
            )
            .unwrap()
        };
        let allowed = || vec![(aor.to_owned(), uri.to_owned())];
        let mut server = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        server.enable_durable_udp(allowed()).unwrap();
        let contact = "Contact: <sip:alice@127.0.0.1:5061>;expires=60\r\n";
        let n = challenge(&mut server, peer, 0, 1, "challenge-durable", contact);
        let packet = request(2, "durable", contact, Some(&authorization(&n, None)));
        let message = Message::parse_datagram(&packet, &ParseLimits::default()).unwrap();
        let (reply, candidate) = server.prepare_durable(&message, &packet, peer, 1).unwrap();
        assert!(reply.starts_with(b"SIP/2.0 200 "));
        let candidate = candidate.unwrap();
        assert!(!server.source_active(aor, uri, peer, 1));
        let bytes = server.encode_durable(&candidate, 1, 1000, 1).unwrap();
        let mut recovered = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        recovered.enable_durable_udp(allowed()).unwrap();
        recovered.recover_durable(&bytes, 0, 1001, 1).unwrap();
        assert!(recovered.source_active(aor, uri, peer, 0));
        assert!(!recovered.source_active(aor, uri, "127.0.0.1:5062".parse().unwrap(), 0));
        assert_eq!(recovered.resolve(aor, 0).unwrap().peer, peer);
        server.commit_durable(candidate, &reply, 1).unwrap();
        assert!(server.source_active(aor, uri, peer, 1));
    }
    #[test]
    fn durable_ack_recomputes_expiry_and_never_acknowledges_expired_binding() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let aor = "sip:alice@sip.lab.invalid";
        let uri = "sip:alice@127.0.0.1:5061";
        let credentials = || {
            Credentials::parse(
                format!(
                    "alice:sip.lab.invalid:{}\n",
                    hash("alice:sip.lab.invalid:synthetic-password")
                )
                .as_bytes(),
                "sip.lab.invalid",
            )
            .unwrap()
        };
        let mut server = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        server
            .enable_durable_udp(vec![(aor.into(), uri.into())])
            .unwrap();
        let contact = "Contact: <sip:alice@127.0.0.1:5061>;expires=5\r\n";
        let n = challenge(&mut server, peer, 0, 1, "expiry-c", contact);
        let packet = request(2, "expiry-r", contact, Some(&authorization(&n, None)));
        let message = Message::parse_datagram(&packet, &ParseLimits::default()).unwrap();
        let (reply, candidate) = server.prepare_durable(&message, &packet, peer, 1).unwrap();
        let reply = server
            .commit_durable(candidate.unwrap(), &reply, 3)
            .unwrap();
        assert!(String::from_utf8_lossy(&reply).contains(";expires=3"));
        assert_eq!(server.handle(&message, &packet, peer, 3).unwrap(), reply);
        assert!(
            server
                .handle(&message, &packet, peer, 6)
                .unwrap()
                .starts_with(b"SIP/2.0 403 ")
        );
        let mut server = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        server
            .enable_durable_udp(vec![(aor.into(), uri.into())])
            .unwrap();
        let short = "Contact: <sip:alice@127.0.0.1:5061>;expires=1\r\n";
        let n = challenge(&mut server, peer, 0, 1, "short-c", short);
        let packet = request(2, "short-r", short, Some(&authorization(&n, None)));
        let message = Message::parse_datagram(&packet, &ParseLimits::default()).unwrap();
        let (reply, candidate) = server.prepare_durable(&message, &packet, peer, 1).unwrap();
        assert!(
            server
                .commit_durable(candidate.unwrap(), &reply, 2)
                .is_err()
        );
        assert!(!server.source_active(aor, uri, peer, 2));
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
    fn nat_packet(seq: u32, branch: &str, contact: &str, auth: Option<&str>) -> Vec<u8> {
        let wire = String::from_utf8(request(seq, branch, contact, auth)).unwrap();
        wire.replace(";branch=z9hG4bK-", ";rport;branch=z9hG4bK-")
            .replace(
                "Content-Length: 0",
                &format!("X-Lab-Padding: {}\r\nContent-Length: 0", "x".repeat(256)),
            )
            .into_bytes()
    }
    #[test]
    fn received_udp_rebind_requires_new_source_auth_and_rejects_delayed_old_replay() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let rebound: SocketAddr = "127.0.0.1:5062".parse().unwrap();
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let credentials = Credentials::parse(
            format!("alice:sip.lab.invalid:{ha1}\n").as_bytes(),
            "sip.lab.invalid",
        )
        .unwrap();
        let mut server = Server::new("sip.lab.invalid".into(), credentials, 30).unwrap();
        server.enable_received_udp().unwrap();
        let contact = "Contact: <sip:alice@10.2.3.4:5060>;expires=10\r\n";
        let c1 = nat_packet(1, "nat-challenge-1", contact, None);
        let first_challenge = send(&mut server, &c1, peer, 0);
        assert!(first_challenge.starts_with(b"SIP/2.0 401 "));
        assert!(
            String::from_utf8_lossy(&first_challenge).contains("received=127.0.0.1;rport=5061")
        );
        assert!(first_challenge.len() <= c1.len());
        let old = nat_packet(
            2,
            "nat-1",
            contact,
            Some(&authorization(&nonce(&first_challenge), None)),
        );
        assert!(send(&mut server, &old, peer, 1).starts_with(b"SIP/2.0 200 "));
        let aor = "sip:alice@sip.lab.invalid";
        let uri = "sip:alice@10.2.3.4:5060";
        assert!(server.source_active(aor, uri, peer, 1));
        assert_eq!(server.resolve(aor, 1).unwrap().peer, peer);
        assert!(!server.source_active(aor, uri, rebound, 1));
        assert!(send(&mut server, &old, rebound, 1).starts_with(b"SIP/2.0 403 "));
        let c2 = nat_packet(3, "nat-challenge-2", contact, None);
        let second_challenge = send(&mut server, &c2, rebound, 2);
        assert!(second_challenge.starts_with(b"SIP/2.0 401 "));
        let refreshed = nat_packet(
            4,
            "nat-2",
            contact,
            Some(&authorization(&nonce(&second_challenge), None)),
        );
        assert!(send(&mut server, &refreshed, rebound, 2).starts_with(b"SIP/2.0 200 "));
        assert!(!server.source_active(aor, uri, peer, 2));
        assert!(server.source_active(aor, uri, rebound, 2));
        assert_eq!(server.resolve(aor, 2).unwrap().peer, rebound);
        assert!(send(&mut server, &old, peer, 3).starts_with(b"SIP/2.0 403 "));
        assert_eq!(server.resolve(aor, 3).unwrap().peer, rebound);
        assert!(!server.source_active("sip:alice@other.invalid", uri, rebound, 3));
        assert!(!server.source_active(aor, "sip:bob@10.2.3.4:5060", rebound, 3));
        assert!(server.resolve(aor, 12).is_none());
        assert!(!server.source_active(aor, uri, rebound, 12));
    }
    #[test]
    fn received_udp_profile_is_opt_in_and_cannot_restore_unproven_flows() {
        let ha1 = hash("alice:sip.lab.invalid:synthetic-password");
        let credentials = || {
            Credentials::parse(
                format!("alice:sip.lab.invalid:{ha1}\n").as_bytes(),
                "sip.lab.invalid",
            )
            .unwrap()
        };
        let allowed = || {
            vec![(
                "sip:alice@sip.lab.invalid".into(),
                "sip:alice@127.0.0.1:5061".into(),
            )]
        };
        let mut first = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        first.enable_received_udp().unwrap();
        assert!(first.enable_durable_udp(allowed()).is_err());
        let mut second = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        second.enable_durable_udp(allowed()).unwrap();
        assert!(second.enable_received_udp().is_err());
        let connection = flow(44, false);
        let ws = ws_request(
            1,
            "mixed",
            "Contact: <sip:alice@host.invalid;transport=ws>\r\n",
            None,
            false,
        );
        assert!(send_flow(&mut first, &ws, &connection, 0).is_none());
        let mut third = Server::new("sip.lab.invalid".into(), credentials(), 30).unwrap();
        assert!(send_flow(&mut third, &ws, &connection, 0).is_some());
        assert!(third.enable_received_udp().is_err());
        let peer = "127.0.0.1:5061".parse().unwrap();
        let no_rport = request(
            1,
            "nat-no-rport",
            "Contact: <sip:alice@10.2.3.4:5060>\r\n",
            None,
        );
        assert!(send(&mut first, &no_rport, peer, 0).starts_with(b"SIP/2.0 403 "));
        let minimal = request(1, "min", "Contact: <sip:alice@10.2.3.4:5060>\r\n", None);
        let minimal = String::from_utf8(minimal)
            .unwrap()
            .replace(";branch=z9hG4bK-", ";rport;branch=z9hG4bK-")
            .into_bytes();
        let parsed = Message::parse_datagram(&minimal, &ParseLimits::default()).unwrap();
        assert!(first.handle(&parsed, &minimal, peer, 0).is_none());
        assert!(first.resolve("sip:alice@sip.lab.invalid", 0).is_none());
    }
    #[test]
    fn received_udp_proof_changes_on_refresh_aba_or_generation() {
        let domain = "sip.lab.invalid";
        let alice = "sip:alice@sip.lab.invalid";
        let bob = "sip:bob@sip.lab.invalid";
        let alice_peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let bob_peer: SocketAddr = "127.0.0.1:5062".parse().unwrap();
        let alice_uri = "sip:alice@10.0.0.2:5061";
        let bob_uri = "sip:bob@10.0.0.3:5062";
        let creds = Credentials::parse(
            format!(
                "alice:{domain}:{}\nbob:{domain}:{}\n",
                hash("alice:sip.lab.invalid:synthetic-password"),
                hash("bob:sip.lab.invalid:synthetic-password")
            )
            .as_bytes(),
            domain,
        )
        .unwrap();
        let mut server = Server::new(domain.into(), creds, 30).unwrap();
        server.enable_received_udp().unwrap();
        let bind = |aor: &str, uri: &str, peer: SocketAddr, seq: u32| Registration {
            aor: aor.into(),
            call_id: format!("call-{aor}"),
            cseq: seq,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: uri.into(),
                expires: 10,
                q: 1000,
                flow: Some(peer.to_string()),
            }]),
        };
        server
            .registrar
            .register(0, alice, bind(alice, alice_uri, alice_peer, 1))
            .unwrap();
        server
            .registrar
            .register(0, bob, bind(bob, bob_uri, bob_peer, 1))
            .unwrap();
        let initial = server
            .received_udp_proof(alice, alice_uri, alice_peer, bob, 1, 0)
            .unwrap();
        assert!(
            server
                .received_udp_proof(alice, alice_uri, alice_peer, bob, 1, 0)
                .unwrap()
                == initial
        );
        assert!(
            server
                .received_udp_proof(alice, alice_uri, alice_peer, bob, 2, 0)
                .unwrap()
                != initial
        );
        server
            .registrar
            .register(
                1,
                bob,
                bind(bob, bob_uri, "127.0.0.1:5099".parse().unwrap(), 2),
            )
            .unwrap();
        server
            .registrar
            .register(2, bob, bind(bob, bob_uri, bob_peer, 3))
            .unwrap();
        assert!(
            server
                .received_udp_proof(alice, alice_uri, alice_peer, bob, 1, 2)
                .unwrap()
                != initial
        );
        server
            .registrar
            .register(3, alice, bind(alice, alice_uri, alice_peer, 2))
            .unwrap();
        assert!(
            server
                .received_udp_proof(alice, alice_uri, alice_peer, bob, 1, 3)
                .unwrap()
                != initial
        );
        assert!(
            server
                .received_udp_proof(alice, alice_uri, alice_peer, bob, 1, 12)
                .is_none()
        );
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
