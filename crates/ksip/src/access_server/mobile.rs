//! Registration-scoped mobile push bridge. This module owns no SIP transaction:
//! the access owner must serialize calls with its registrar and flow registry.
use ksip::{
    access::{
        device::{DeviceEvent, Store},
        secrets::EnvSecrets,
    },
    push::{
        self, GatewayAuth, PushClient,
        contact::Wake,
        journal::FileJournal,
        publication::{Intent, Outcome, Submitted},
        worker::Worker,
    },
    ws_upstream::Event,
};
use ksip_config::AccessConfig;
use ksip_registrar::{CommittedRegistration, Registrar};
use ksip_sip::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU64,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Full,
    Unavailable,
    Stale,
}
struct Pending {
    flow: NonZeroU64,
    sip_user: String,
    digest: [u8; 32],
    intent: Intent,
    wake: Option<Wake>,
    mobile_device: Option<String>,
    deadline_ms: u64,
}
struct Authorized {
    flow: NonZeroU64,
    registration: CommittedRegistration,
    device: Option<DeviceEvent>,
    identity_expiry: u64,
}
/// Sanitized request and host-only binding for the coordinator. The ticket must
/// be retained only if that exact request returns Begin::Pending.
pub struct Prepared {
    pub message: Message,
    pub original_digest: [u8; 32],
    pub binding: Option<ksip::access::registration::PushBinding>,
    pub mobile_device: Option<String>,
    pub ticket: Option<Ticket>,
}
impl Prepared {
    pub fn has_wake(&self) -> bool {
        self.ticket
            .as_ref()
            .is_some_and(|ticket| ticket.wake.is_some())
    }
}
pub struct Ticket {
    sip_user: String,
    digest: [u8; 32],
    intent: Intent,
    wake: Option<Wake>,
    mobile_device: Option<String>,
}
/// The caller must resolve the fingerprint through the bounded parked-call index,
/// and recheck the exact transaction, device and flow before claim or decline.
pub struct CommittedWake {
    pub fingerprint: String,
    pub decline: bool,
    pub device: DeviceEvent,
    pub flow: NonZeroU64,
}
/// Only a verified mobile registration with no wake marker may satisfy
/// a lookup that is still waiting for its offline policy result.
pub enum Observation {
    Ignored,
    Ordinary,
    Wake(CommittedWake),
}
/// Call effect staged by the native parking owner after its transaction commit.
pub enum CallIntent {
    Wake {
        call_id: String,
        caller: String,
        display: String,
    },
    Cancel {
        call_id: String,
    },
}
/// Configured accounts and one exclusive journal. No data is logged here.
pub struct Mobile {
    domain: String,
    accounts: HashMap<String, (String, String)>,
    capacity: usize,
    registration_timeout_ms: u64,
    push_timeout: Duration,
    pending: HashMap<u64, Pending>,
    authorized: HashMap<String, Authorized>,
    calls: HashSet<String>,
    owner: push::publication::Owner<GatewayAuth>,
}
impl Mobile {
    /// A private pre-existing journal directory is mandatory.
    pub fn new(profile: &AccessConfig, secrets: &EnvSecrets) -> Result<Option<Self>, Error> {
        let Some(config) = profile.push.as_ref() else {
            return Ok(None);
        };
        if !config.trusted_isolated_network
            || !config.journal_path.is_absolute()
            || !(1..=5000).contains(&config.timeout_ms)
            || profile.pending_capacity == 0
            || profile.pending_capacity > 256
        {
            return Err(Error::Invalid);
        }
        let accounts = account_scope(profile)?;
        let key = GatewayAuth::new(secrets.push_key().ok_or(Error::Denied)?)
            .map_err(|_| Error::Denied)?;
        let client = if config.endpoint.ip().is_loopback() {
            PushClient::new(config.endpoint, &profile.allowed_sip_domain, key)
        } else {
            PushClient::isolated_lab(config.endpoint, &profile.allowed_sip_domain, key)
        }
        .map_err(|_| Error::Invalid)?;
        let journal = FileJournal::open_with_capacity(&config.journal_path, config.journal_max_ids)
            .map_err(|_| Error::Unavailable)?;
        let worker = Worker::new(client).map_err(|_| Error::Unavailable)?;
        Ok(Some(Self {
            domain: profile.allowed_sip_domain.clone(),
            accounts,
            capacity: profile.pending_capacity,
            registration_timeout_ms: profile.registration_timeout_ms,
            push_timeout: Duration::from_millis(config.timeout_ms),
            pending: HashMap::new(),
            authorized: HashMap::new(),
            calls: HashSet::new(),
            owner: push::publication::Owner::new(worker, journal),
        }))
    }
    pub(super) fn journal_usage(&self) -> push::journal::Usage {
        self.owner.journal_usage()
    }
    /// Includes ordinary REGISTER requests. The caller must use the returned
    /// sanitized message and original digest for transaction matching.
    pub fn prepare(
        &mut self,
        message: &Message,
        secure: bool,
        now_ms: u64,
    ) -> Result<Prepared, Error> {
        self.pending.retain(|_, p| p.deadline_ms > now_ms);
        let fields = message
            .register_fields_websocket(&self.domain, secure)
            .map_err(|_| Error::Denied)?;
        let (identity, _) = self.accounts.get(fields.user).ok_or(Error::Denied)?;
        let mobile = fields
            .user
            .strip_prefix("m-")
            .is_some_and(|alias| alias.eq_ignore_ascii_case(identity));
        let parsed = push::contact::parse(message).map_err(|_| Error::Invalid)?;
        if !mobile
            && (parsed.binding.is_some()
                || parsed.wake.is_some()
                || message
                    .header_values(&push::headers::configured().ok_or(Error::Invalid)?.revoke)
                    .next()
                    .is_some())
        {
            return Err(Error::Denied);
        }
        if mobile && self.pending.len() >= self.capacity {
            return Err(Error::Full);
        }
        let is_refresh = parsed.action == push::contact::BindingAction::Refresh;
        let ticket_device = if mobile { parsed.device } else { None };
        let mobile_device = if is_refresh {
            ticket_device.clone()
        } else {
            None
        };
        let prepared = push::publication::prepare(message).map_err(|_| Error::Invalid)?;
        let ticket = mobile.then(|| Ticket {
            sip_user: fields.user.to_owned(),
            digest: prepared.original_digest,
            intent: prepared.intent,
            wake: prepared.wake,
            mobile_device: ticket_device,
        });
        Ok(Prepared {
            message: prepared.message,
            original_digest: prepared.original_digest,
            binding: prepared.binding,
            mobile_device,
            ticket,
        })
    }
    /// Call only for Begin::Pending, after submitting the matching Prepared
    /// message/binding/digest to the upstream coordinator. Never track retransmits.
    pub fn begin(
        &mut self,
        id: u64,
        flow: NonZeroU64,
        ticket: Option<Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let Some(ticket) = ticket else {
            return Ok(());
        };
        self.pending.retain(|_, p| p.deadline_ms > now_ms);
        if id == 0 || self.pending.contains_key(&id) || self.pending.len() >= self.capacity {
            return Err(Error::Full);
        }
        let deadline_ms = now_ms
            .checked_add(self.registration_timeout_ms)
            .ok_or(Error::Invalid)?;
        self.pending.insert(
            id,
            Pending {
                flow,
                sip_user: ticket.sip_user,
                digest: ticket.digest,
                intent: ticket.intent,
                wake: ticket.wake,
                mobile_device: ticket.mobile_device,
                deadline_ms,
            },
        );
        Ok(())
    }
    pub fn disconnect(&mut self, flow: NonZeroU64) {
        self.pending.retain(|_, p| p.flow != flow);
        self.authorized.retain(|_, a| a.flow != flow);
    }
    /// Call on each event before handing it onward. The event's publication is
    /// consumed only after the exact pending registration and identity are verified.
    pub fn observe(
        &mut self,
        event: &mut Event,
        now_ms: u64,
        wall: u64,
        registrar: &mut Registrar,
        devices: &mut Store,
        live: impl Fn(NonZeroU64) -> bool + Copy,
    ) -> Result<Observation, Error> {
        let Event::Committed {
            id,
            revision,
            flow,
            sip_user,
            identity,
            tenant,
            registration,
            device,
            publication,
        } = event
        else {
            return Ok(Observation::Ignored);
        };
        let Some(pending) = self.pending.remove(id) else {
            return Ok(Observation::Ignored);
        };
        let (account_identity, account_tenant) =
            self.accounts.get(sip_user).ok_or(Error::Denied)?;
        if pending.flow != *flow
            || pending.sip_user != *sip_user
            || *revision != 1
            || pending.deadline_ms <= now_ms
            || !live(*flow)
            || tenant != account_tenant
            || identity.tenant != *account_tenant
            || identity.expires_at <= wall
            || account_identity != &identity.user
        {
            return Err(Error::Denied);
        }
        let Some(committed) = registration.as_ref() else {
            if pending.wake.is_some() || publication.is_some() {
                return Err(Error::Denied);
            }
            return Ok(Observation::Ignored);
        };
        let expected_aor = format!(
            "sip:{}.{}@{}",
            pending.sip_user, account_tenant, self.domain
        );
        if committed.aor != expected_aor {
            return Err(Error::Denied);
        }
        if registrar
            .recheck(now_ms / 1000, &committed.aor, committed.revision, None)
            .is_err()
        {
            return Err(Error::Stale);
        }
        if pending.wake.is_some() && pending.mobile_device.is_none() {
            return Err(Error::Denied);
        }
        let verified_device = match device.as_ref() {
            Some(event) if event.active => {
                if event.tenant != *account_tenant
                    || event.aor != committed.aor
                    || event.registration_revision != committed.revision
                {
                    return Err(Error::Denied);
                }
                if let Some(expected) = pending.mobile_device.as_deref()
                    && !devices.matches_mobile_event(event, expected)
                {
                    return Err(Error::Denied);
                }
                let proof = devices
                    .recheck(now_ms / 1000, event, registrar, live)
                    .map_err(|_| Error::Stale)?;
                if proof.flow != *flow {
                    return Err(Error::Denied);
                }
                Some(event.clone())
            }
            Some(event) => {
                if event.tenant != *account_tenant
                    || event.aor != committed.aor
                    || event.registration_revision != committed.revision
                {
                    return Err(Error::Denied);
                }
                None
            }
            None => None,
        };
        let observation = match pending.wake {
            Some(wake) => Observation::Wake(CommittedWake {
                fingerprint: wake.fingerprint,
                decline: wake.decline,
                device: verified_device.clone().ok_or(Error::Denied)?,
                flow: *flow,
            }),
            None if pending.mobile_device.is_some() && verified_device.is_some() => {
                Observation::Ordinary
            }
            None => Observation::Ignored,
        };
        if let Some(p) = publication.as_mut()
            && p.active
        {
            p.binding.session_expiry = Some(utc_expiry(identity.expires_at)?);
        }
        let effect_id = effect_id(account_tenant, &pending.digest);
        let gateway_aor = self.gateway_aor(account_tenant, &committed.aor)?;
        let result = self
            .owner
            .publish_mapped(
                account_tenant,
                &effect_id,
                pending.intent,
                Some(committed),
                if pending.mobile_device.is_some() {
                    device.as_ref()
                } else {
                    None
                },
                publication.take(),
                self.push_timeout,
                &self.domain,
                &gateway_aor,
            )
            .map_err(|_| Error::Unavailable)?;
        if result == Submitted::ReservationPending {
            if self.authorized.len() >= self.capacity {
                return Err(Error::Full);
            }
            self.authorized.insert(
                effect_id,
                Authorized {
                    flow: *flow,
                    registration: committed.clone(),
                    device: verified_device,
                    identity_expiry: identity.expires_at,
                },
            );
        }
        Ok(observation)
    }
    fn gateway_aor(&self, tenant: &str, native_aor: &str) -> Result<String, Error> {
        for (sip_user, (identity, account_tenant)) in &self.accounts {
            let is_mobile = sip_user
                .strip_prefix("m-")
                .is_some_and(|alias| alias.eq_ignore_ascii_case(identity));
            if is_mobile
                && tenant == account_tenant
                && native_aor == format!("sip:{sip_user}.{tenant}@{}", self.domain)
            {
                // Android compares call-event callee_aor with the qualified
                // SIP account derived from the current login's tenant code.
                // Binding and wake must use the very same authorized key.
                return Ok(native_aor.to_owned());
            }
        }
        Err(Error::Denied)
    }
    /// The parking owner must commit the wait/cancel and stage its exact effect
    /// ID before calling. No network attempt happens until journal fsync and a
    /// later poll revalidates the ID through `call_authorized`.
    pub fn submit_call(
        &mut self,
        tenant: &str,
        native_aor: &str,
        effect_id: &str,
        intent: CallIntent,
        timeout: Duration,
    ) -> Result<(), Error> {
        if self.authorized.len() + self.calls.len() >= self.capacity {
            return Err(Error::Full);
        }
        let callee = self.gateway_aor(tenant, native_aor)?;
        let event = match intent {
            CallIntent::Wake {
                call_id,
                caller,
                display,
            } => push::worker::CallEvent::Wake {
                call_id,
                callee,
                caller,
                display,
            },
            CallIntent::Cancel { call_id } => push::worker::CallEvent::Cancel { call_id, callee },
        };
        self.owner
            .submit_call(&self.domain, effect_id, event, timeout)
            .map_err(|_| Error::Unavailable)?;
        self.calls.insert(effect_id.to_owned());
        Ok(())
    }
    /// Poll on the native owner loop with current monotonic and wall clocks.
    /// The callback revalidates flow, registration revision and device binding
    /// after journal fsync but before the HTTP effect is queued.
    pub fn poll(
        &mut self,
        now_ms: u64,
        wall: u64,
        registrar: &mut Registrar,
        devices: &mut Store,
        live: impl Fn(NonZeroU64) -> bool + Copy,
        call_authorized: impl Fn(&str) -> bool,
    ) -> Result<Option<(String, Outcome)>, Error> {
        self.pending.retain(|_, p| p.deadline_ms > now_ms);
        let authorized = &self.authorized;
        let calls = &self.calls;
        let output = self
            .owner
            .poll(|id| {
                let Some(a) = authorized.get(id) else {
                    return calls.contains(id) && call_authorized(id);
                };
                if wall >= a.identity_expiry || !live(a.flow) {
                    return false;
                }
                if let Some(device) = a.device.as_ref() {
                    devices
                        .recheck(now_ms / 1000, device, registrar, live)
                        .is_ok_and(|proof| proof.flow == a.flow)
                } else {
                    registrar
                        .recheck(
                            now_ms / 1000,
                            &a.registration.aor,
                            a.registration.revision,
                            None,
                        )
                        .is_ok()
                }
            })
            .map_err(|_| Error::Unavailable)?;
        if let Some((id, outcome)) = output {
            if outcome != Outcome::Queued {
                self.authorized.remove(&id);
                self.calls.remove(&id);
            }
            Ok(Some((id, outcome)))
        } else {
            Ok(None)
        }
    }
}
fn account_scope(profile: &AccessConfig) -> Result<HashMap<String, (String, String)>, Error> {
    let mut accounts = HashMap::new();
    for account in &profile.accounts {
        if account.sip_user.is_empty()
            || account.identity_name.is_empty()
            || account.tenant_code.is_empty()
            || accounts
                .insert(
                    account.sip_user.clone(),
                    (account.identity_name.clone(), account.tenant_code.clone()),
                )
                .is_some()
        {
            return Err(Error::Denied);
        }
    }
    if accounts.is_empty() {
        return Err(Error::Denied);
    }
    Ok(accounts)
}
fn effect_id(tenant: &str, request_digest: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"ksip-push-registration-v1\0");
    h.update((tenant.len() as u64).to_be_bytes());
    h.update(tenant.as_bytes());
    h.update(request_digest);
    let digest = h.finalize();
    let mut id = String::from("reg-");
    use std::fmt::Write;
    for byte in digest {
        let _ = write!(id, "{byte:02x}");
    }
    id
}
fn utc_expiry(timestamp: u64) -> Result<String, Error> {
    let timestamp = i64::try_from(timestamp).map_err(|_| Error::Invalid)?;
    let t = time::OffsetDateTime::from_unix_timestamp(timestamp).map_err(|_| Error::Invalid)?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip::{
        access::{device::Claim, registration::Publication},
        introspection::Identity,
    };
    use ksip_config::{AccessAccount, IntrospectionConfig};
    use ksip_registrar::{Changes, ContactMetadata, ContactUpdate, Limits, Registration};
    use ksip_sip::ParseLimits;
    use std::{
        collections::BTreeMap,
        fs,
        io::{Read, Write},
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        thread,
        time::Instant,
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);
    fn dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "ksip-mobile-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }
    fn fixture() -> AccessConfig {
        AccessConfig {
            hide_via_topology: false,
            feature_events: None,
            dial_users: Vec::new(),
            tenant_dial_users: Default::default(),
            ws_advertised: None,
            wss_advertised: None,
            advertised: "127.0.0.1:5060".parse().unwrap(),
            upstream: "127.0.0.1:5061".parse().unwrap(),
            allowed_sip_domain: "example.test".into(),
            upstream_realm: "example.test".into(),
            credential_snapshot: "auth.json".into(),
            credential_max_age_seconds: 60,
            pending_capacity: 8,
            max_transactions_per_flow: 64,
            registration_timeout_ms: 3000,
            accounts: vec![
                AccessAccount {
                    sip_user: "m-alice".into(),
                    identity_name: "alice".into(),
                    tenant_code: "customer".into(),
                    upstream_username: "m-alice.customer".into(),
                },
                AccessAccount {
                    sip_user: "alice".into(),
                    identity_name: "alice".into(),
                    tenant_code: "customer".into(),
                    upstream_username: "alice.customer".into(),
                },
            ],
            introspection: IntrospectionConfig {
                endpoint: "127.0.0.1:8080".parse().unwrap(),
                path: "/introspect".into(),
                tenant_header: "admin-guid".into(),
                basic_secret_ref: "env:TEST_BASIC".into(),
                issuer: "https://example.test".into(),
                audience: "test".into(),
                timeout_ms: 1000,
                trusted_isolated_network: true,
            },
            push: None,
        }
    }
    fn mobile(addr: std::net::SocketAddr, dir: &std::path::Path) -> Mobile {
        let worker = Worker::new(
            PushClient::new(addr, "example.test", GatewayAuth::new(&[1; 32]).unwrap()).unwrap(),
        )
        .unwrap();
        Mobile {
            domain: "example.test".into(),
            accounts: HashMap::from([
                ("alice".into(), ("alice".into(), "customer".into())),
                ("m-alice".into(), ("alice".into(), "customer".into())),
            ]),
            capacity: 8,
            registration_timeout_ms: 3000,
            push_timeout: Duration::from_secs(2),
            pending: HashMap::new(),
            authorized: HashMap::new(),
            calls: HashSet::new(),
            owner: push::publication::Owner::new(
                worker,
                FileJournal::open(&dir.join("effects")).unwrap(),
            ),
        }
    }
    fn request(user: &str, contact: &str, extra: &str) -> Message {
        let request = format!(
            "REGISTER sip:example.test SIP/2.0\r\nVia: SIP/2.0/WS client.invalid;branch=z9hG4bK-test\r\nFrom: <sip:{user}@example.test>;tag=x\r\nTo: <sip:{user}@example.test>\r\nCall-ID: synthetic\r\nCSeq: 1 REGISTER\r\nContact: {contact}\r\nExpires: 120\r\n{extra}Content-Length: 0\r\n\r\n"
        );
        Message::parse_datagram(request.as_bytes(), &ParseLimits::default()).unwrap()
    }
    const MOBILE_CONTACT: &str = "<sip:m-alice@client.invalid;transport=ws;pn-provider=fcm;pn-prid=synthetic-token;pn-param=project>;+sip.instance=\"<urn:uuid:device>\";expires=120";
    fn confirmed(
        flow: NonZeroU64,
        device_key: &str,
    ) -> (Registrar, Store, CommittedRegistration, DeviceEvent) {
        let aor = "sip:m-alice.customer@example.test";
        let contact = "sip:m-alice@client.invalid;transport=ws";
        let mut registrar = Registrar::new(Limits::default(), &[aor]).unwrap();
        let r = Registration {
            aor: aor.into(),
            call_id: "synthetic".into(),
            cseq: 1,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: contact.into(),
                expires: 120,
                q: 1000,
                flow: Some(flow.get().to_string()),
            }]),
        };
        let metadata = BTreeMap::from([(
            contact.into(),
            ContactMetadata {
                flow_id: Some(flow),
                ..Default::default()
            },
        )]);
        let (_, event) = registrar
            .register_with_metadata(1, aor, r, metadata, |_| Ok::<_, ()>(()))
            .unwrap();
        let event = event.unwrap();
        let mut devices = Store::new(8).unwrap();
        let device = devices
            .confirm(
                1,
                Claim {
                    tenant: "customer",
                    aor,
                    device_key,
                    contact,
                    flow,
                },
                event.revision,
                &mut registrar,
            )
            .unwrap();
        (registrar, devices, event, device)
    }
    #[test]
    fn scope_uses_each_account_tenant_not_introspection_header() {
        let mut p = fixture();
        assert_eq!(account_scope(&p).unwrap()["m-alice"].1, "customer");
        p.accounts[1].tenant_code = "other".into();
        assert_eq!(account_scope(&p).unwrap()["alice"].1, "other");
        p.accounts[1].sip_user = "m-alice".into();
        assert_eq!(account_scope(&p), Err(Error::Denied));
    }
    #[test]
    fn multi_tenant_gateway_mapping_requires_exact_account_tenant() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut mobile = mobile(listener.local_addr().unwrap(), &d);
        mobile
            .accounts
            .insert("m-bob".into(), ("bob".into(), "other".into()));
        assert_eq!(
            mobile.gateway_aor("customer", "sip:m-alice.customer@example.test"),
            Ok("sip:m-alice.customer@example.test".into())
        );
        assert_eq!(
            mobile.gateway_aor("other", "sip:m-bob.other@example.test"),
            Ok("sip:m-bob.other@example.test".into())
        );
        assert_eq!(
            mobile.gateway_aor("customer", "sip:m-bob.other@example.test"),
            Err(Error::Denied)
        );
        assert_eq!(
            mobile.gateway_aor("other", "sip:m-alice.customer@example.test"),
            Err(Error::Denied)
        );
        assert_eq!(
            mobile.gateway_aor("other", "sip:m-alice.other@example.test"),
            Err(Error::Denied)
        );
        assert_ne!(
            effect_id("customer", &[7; 32]),
            effect_id("other", &[7; 32])
        );
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn registration_commit_with_another_tenant_cannot_publish() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut mobile = mobile(listener.local_addr().unwrap(), &d);
        mobile
            .accounts
            .insert("m-bob".into(), ("bob".into(), "other".into()));
        let flow = NonZeroU64::new(9).unwrap();
        let prepared = mobile
            .prepare(&request("m-alice", MOBILE_CONTACT, ""), false, 1000)
            .unwrap();
        mobile.begin(1, flow, prepared.ticket, 1000).unwrap();
        let (mut registrar, mut devices, registration, device) = confirmed(flow, "device");
        let mut event = Event::Committed {
            id: 1,
            revision: 1,
            flow,
            sip_user: "m-alice".into(),
            identity: Identity {
                subject: "s".into(),
                tenant: "other".into(),
                user: "alice".into(),
                expires_at: 1_700_001_000,
            },
            tenant: "other".into(),
            registration: Some(registration.clone()),
            device: Some(device),
            publication: Some(Publication {
                aor: registration.aor,
                binding: prepared.binding.unwrap(),
                active: true,
            }),
        };
        assert!(matches!(
            mobile.observe(
                &mut event,
                1100,
                1_700_000_000,
                &mut registrar,
                &mut devices,
                |id| id == flow
            ),
            Err(Error::Denied)
        ));
        assert!(mobile.authorized.is_empty());
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn browser_is_accepted_without_mobile_effects_and_cannot_submit_tokens() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut mobile = mobile(listener.local_addr().unwrap(), &d);
        let browser = request(
            "alice",
            "<sip:alice@client.invalid;transport=ws>;expires=120",
            "",
        );
        let prepared = mobile.prepare(&browser, false, 1).unwrap();
        assert!(prepared.ticket.is_none());
        assert!(prepared.binding.is_none());
        assert!(matches!(
            mobile.prepare(&request("alice", MOBILE_CONTACT, ""), false, 1),
            Err(Error::Denied)
        ));
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn flutter_register_with_ice_capability_and_display_name() {
        let dir = dir();
        let mut adapter = mobile("127.0.0.1:8080".parse().unwrap(), &dir);
        let wire = |flags: &str| {
            let contact = MOBILE_CONTACT.replace(
                ";+sip.instance",
                &format!(";{flags};reg-id=1;+sip.instance"),
            );
            let bytes = request("m-alice", &contact, "").serialize();
            let text = String::from_utf8(bytes)
                .unwrap()
                .replace("From: <", "From: \"Mobile Alice\" <");
            Message::parse_datagram(text.as_bytes(), &ParseLimits::default()).unwrap()
        };
        let prepared = adapter.prepare(&wire("+sip.ice"), false, 0).unwrap();
        assert!(prepared.binding.is_some());
        assert!(prepared.mobile_device.is_none());
        assert!(
            !String::from_utf8(prepared.message.serialize())
                .unwrap()
                .contains("pn-prid")
        );
        for invalid in ["+sip.ice;+SIP.ICE", "+sip.ice=1", "+other"] {
            assert!(adapter.prepare(&wire(invalid), false, 0).is_err());
        }
        drop(adapter);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn committed_matching_mobile_publishes_only_after_revalidation() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let journal = d.join("effects");
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert!(!fs::read_to_string(journal).unwrap().is_empty());
            let mut bytes = Vec::new();
            let mut b = [0u8; 1024];
            loop {
                let n = socket.read(&mut b).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&b[..n]);
                if let Some(end) = bytes.windows(4).position(|v| v == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                    let len: usize = headers
                        .lines()
                        .find_map(|x| x.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + len {
                        let body: serde_json::Value =
                            serde_json::from_slice(&bytes[end + 4..]).unwrap();
                        assert_eq!(body["tenant"], "example.test");
                        assert_eq!(body["aor"], "sip:m-alice.customer@example.test");
                        assert_eq!(body["session_expires_at_utc"], "2023-11-14T22:30:00Z");
                        break;
                    }
                }
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let mut mobile = mobile(addr, &d);
        let flow = NonZeroU64::new(9).unwrap();
        let wake = "a".repeat(64);
        let raw = request(
            "m-alice",
            MOBILE_CONTACT,
            &format!("X-Ksip-Push-Wake: {wake}\r\n"),
        );
        let prepared = mobile.prepare(&raw, false, 1000).unwrap();
        assert!(prepared.has_wake());
        assert!(prepared.mobile_device.is_none());
        assert!(
            !String::from_utf8(prepared.message.serialize())
                .unwrap()
                .contains("synthetic-token")
        );
        mobile.begin(1, flow, prepared.ticket, 1000).unwrap();
        let (mut registrar, mut devices, registration, device) = confirmed(flow, "device");
        let mut event = Event::Committed {
            id: 1,
            revision: 1,
            flow,
            sip_user: "m-alice".into(),
            identity: Identity {
                subject: "s".into(),
                tenant: "customer".into(),
                user: "alice".into(),
                expires_at: 1_700_001_000,
            },
            tenant: "customer".into(),
            registration: Some(registration.clone()),
            device: Some(device),
            publication: Some(Publication {
                aor: registration.aor.clone(),
                binding: prepared.binding.unwrap(),
                active: true,
            }),
        };
        let Observation::Wake(result) = mobile
            .observe(
                &mut event,
                1100,
                1_700_000_000,
                &mut registrar,
                &mut devices,
                |id| id == flow,
            )
            .unwrap()
        else {
            panic!("expected a committed wake");
        };
        assert_eq!(result.fingerprint, wake);
        assert_eq!(result.flow, flow);
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut queued = false;
        loop {
            if let Some(result) = mobile
                .poll(
                    1200,
                    1_700_000_000,
                    &mut registrar,
                    &mut devices,
                    |id| id == flow,
                    |_| false,
                )
                .unwrap()
            {
                if result.1 == Outcome::Queued {
                    queued = true;
                }
                if result.1 == Outcome::Completed {
                    break;
                }
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        assert!(queued);
        server.join().unwrap();
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn mismatched_mobile_device_never_emits_wake_or_push() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut mobile = mobile(listener.local_addr().unwrap(), &d);
        let flow = NonZeroU64::new(9).unwrap();
        let raw = request(
            "m-alice",
            MOBILE_CONTACT,
            &format!("X-Ksip-Push-Wake: {}\r\n", "a".repeat(64)),
        );
        let prepared = mobile.prepare(&raw, false, 1000).unwrap();
        mobile.begin(1, flow, prepared.ticket, 1000).unwrap();
        let (mut registrar, mut devices, registration, device) = confirmed(flow, "other-device");
        let mut event = Event::Committed {
            id: 1,
            revision: 1,
            flow,
            sip_user: "m-alice".into(),
            identity: Identity {
                subject: "s".into(),
                tenant: "customer".into(),
                user: "alice".into(),
                expires_at: 1_700_001_000,
            },
            tenant: "customer".into(),
            registration: Some(registration.clone()),
            device: Some(device),
            publication: Some(Publication {
                aor: registration.aor.clone(),
                binding: prepared.binding.unwrap(),
                active: true,
            }),
        };
        assert!(matches!(
            mobile.observe(
                &mut event,
                1100,
                1_700_000_000,
                &mut registrar,
                &mut devices,
                |id| id == flow
            ),
            Err(Error::Denied)
        ));
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn tokenless_wake_requires_existing_matching_device_and_refreshes() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                    let length: usize = headers
                        .lines()
                        .find_map(|s| s.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + length {
                        assert!(headers.starts_with("POST /internal/v1/push-bindings/refresh "));
                        let body: serde_json::Value =
                            serde_json::from_slice(&bytes[end + 4..]).unwrap();
                        assert_eq!(body["device_id"], "device");
                        assert!(body.get("push_resource_id").is_none());
                        break;
                    }
                }
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let mut mobile = mobile(addr, &d);
        let flow = NonZeroU64::new(9).unwrap();
        let contact = "<sip:m-alice@client.invalid;transport=ws>;+sip.instance=\"<urn:uuid:device>\";expires=120";
        let prepared = mobile
            .prepare(
                &request(
                    "m-alice",
                    contact,
                    &format!("X-Ksip-Push-Wake: {}\r\n", "a".repeat(64)),
                ),
                false,
                1000,
            )
            .unwrap();
        assert!(prepared.binding.is_none());
        assert_eq!(prepared.mobile_device.as_deref(), Some("device"));
        mobile.begin(1, flow, prepared.ticket, 1000).unwrap();
        let (mut registrar, mut devices, registration, device) = confirmed(flow, "device");
        let mut event = Event::Committed {
            id: 1,
            revision: 1,
            flow,
            sip_user: "m-alice".into(),
            identity: Identity {
                subject: "s".into(),
                tenant: "customer".into(),
                user: "alice".into(),
                expires_at: 1_700_001_000,
            },
            tenant: "customer".into(),
            registration: Some(registration),
            device: Some(device),
            publication: None,
        };
        assert!(matches!(
            mobile
                .observe(
                    &mut event,
                    1100,
                    1_700_000_000,
                    &mut registrar,
                    &mut devices,
                    |id| id == flow
                )
                .unwrap(),
            Observation::Wake(_)
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if mobile
                .poll(
                    1200,
                    1_700_000_000,
                    &mut registrar,
                    &mut devices,
                    |id| id == flow,
                    |_| false,
                )
                .unwrap()
                .is_some_and(|(_, outcome)| outcome == Outcome::Completed)
            {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        server.join().unwrap();
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn disconnect_after_commit_suppresses_pending_push() {
        let d = dir();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut mobile = mobile(listener.local_addr().unwrap(), &d);
        let flow = NonZeroU64::new(9).unwrap();
        let prepared = mobile
            .prepare(&request("m-alice", MOBILE_CONTACT, ""), false, 1000)
            .unwrap();
        mobile.begin(1, flow, prepared.ticket, 1000).unwrap();
        let (mut registrar, mut devices, registration, device) = confirmed(flow, "device");
        let mut event = Event::Committed {
            id: 1,
            revision: 1,
            flow,
            sip_user: "m-alice".into(),
            identity: Identity {
                subject: "s".into(),
                tenant: "customer".into(),
                user: "alice".into(),
                expires_at: 1_700_001_000,
            },
            tenant: "customer".into(),
            registration: Some(registration.clone()),
            device: Some(device),
            publication: Some(Publication {
                aor: registration.aor.clone(),
                binding: prepared.binding.unwrap(),
                active: true,
            }),
        };
        let observation = mobile
            .observe(
                &mut event,
                1100,
                1_700_000_000,
                &mut registrar,
                &mut devices,
                |id| id == flow,
            )
            .unwrap();
        assert!(matches!(observation, Observation::Ordinary));
        // Once consumed, the same event no longer proves a fresh registration.
        assert!(matches!(
            mobile.observe(
                &mut event,
                1100,
                1_700_000_000,
                &mut registrar,
                &mut devices,
                |id| id == flow
            ),
            Ok(Observation::Ignored)
        ));
        mobile.disconnect(flow);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(outcome) = mobile
                .poll(
                    1200,
                    1_700_000_000,
                    &mut registrar,
                    &mut devices,
                    |_| false,
                    |_| false,
                )
                .unwrap()
            {
                assert_eq!(outcome.1, Outcome::Suppressed);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn call_effect_uses_exact_gateway_mapping_and_durable_reservation() {
        let d = dir();
        let journal = d.join("effects");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert_eq!(fs::read_to_string(journal).unwrap(), "wake-effect\n");
            let mut bytes = Vec::new();
            let mut buf = [0; 1024];
            loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&bytes[..end]).unwrap();
                    let len: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if bytes.len() >= end + 4 + len {
                        let body: serde_json::Value =
                            serde_json::from_slice(&bytes[end + 4..]).unwrap();
                        assert_eq!(body["tenant"], "example.test");
                        assert_eq!(body["callee_aor"], "sip:m-alice.customer@example.test");
                        assert_eq!(body["event_type"], "invite");
                        break;
                    }
                }
            }
            socket.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 34\r\n\r\n{\"accepted\":true,\"target_count\":1}").unwrap();
        });
        let mut mobile = mobile(addr, &d);
        assert_eq!(
            mobile.submit_call(
                "wrong",
                "sip:m-alice.customer@example.test",
                "bad",
                CallIntent::Cancel {
                    call_id: "call".into()
                },
                Duration::from_secs(1)
            ),
            Err(Error::Denied)
        );
        assert_eq!(
            mobile.submit_call(
                "customer",
                "sip:alice.customer@example.test",
                "bad",
                CallIntent::Cancel {
                    call_id: "call".into()
                },
                Duration::from_secs(1)
            ),
            Err(Error::Denied)
        );
        mobile
            .submit_call(
                "customer",
                "sip:m-alice.customer@example.test",
                "wake-effect",
                CallIntent::Wake {
                    call_id: "call".into(),
                    caller: "sip:alice@example.test".into(),
                    display: String::new(),
                },
                Duration::from_secs(2),
            )
            .unwrap();
        let mut registrar =
            Registrar::new(Limits::default(), &["sip:m-alice.customer@example.test"]).unwrap();
        let mut devices = Store::new(8).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some((id, outcome)) = mobile
                .poll(
                    1000,
                    1_700_000_000,
                    &mut registrar,
                    &mut devices,
                    |_| true,
                    |id| id == "wake-effect",
                )
                .unwrap()
            {
                assert_eq!(id, "wake-effect");
                if outcome == Outcome::Completed {
                    break;
                }
                assert_eq!(outcome, Outcome::Queued);
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
        server.join().unwrap();
        drop(mobile);
        fs::remove_dir_all(d).unwrap();
    }
}
