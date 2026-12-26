//! Dedicated registration profile. The PBX socket belongs exclusively to the
//! client transaction owner. No datagram enters the default UDP routing path.
use ksip::{
    access::{device, policy, secrets},
    introspection,
    logging::{Level, Logger},
    push,
    ws_access::{Incoming, Registry, WebSocketServers},
    ws_upstream::{self as upstream, Begin, Coordinator, Event},
};
use ksip_registrar::Registrar;
use std::{
    net::UdpSocket,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Failure = Box<dyn std::error::Error>;

fn wall_time() -> Result<u64, Failure> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

struct Owner {
    refresh: secrets::RefreshWorker,
    refresh_at: u64,
    refresh_interval: u64,
    upstream: Coordinator,
    policy: policy::PolicyWorker,
    flows: Registry,
    registrar: Registrar,
    devices: device::Store,
    sent_failures: u64,
    committed: u64,
}

impl Owner {
    fn send(&mut self, id: std::num::NonZeroU64, bytes: Vec<u8>) {
        if self.flows.send(id, bytes).is_err() {
            self.sent_failures = self.sent_failures.saturating_add(1);
        }
    }

    fn disconnected(&mut self, id: std::num::NonZeroU64, now: u64) -> Result<(), Failure> {
        self.upstream
            .disconnect(id, now, &mut self.registrar, &mut self.devices)
            .map_err(|_| "access flow invalidation failed")?;
        Ok(())
    }

    fn incoming(&mut self, event: Incoming, now: u64) -> Result<(), Failure> {
        match event {
            Incoming::LocalOptions { id, message } => {
                if let Some(response) = ksip::process_message(&message).response {
                    self.send(id, response);
                }
            }
            Incoming::Disconnected { id } => self.disconnected(id, now)?,
            Incoming::Register {
                id,
                peer,
                secure,
                alive,
                message,
            } => {
                let reject = |code, reason| message.local_response(code, reason).ok();
                let result = match push::contact::parse(&message) {
                    // Wake, decline and subscription effects require an explicit
                    // mobile profile. Never acknowledge unsupported push actions.
                    Ok(meta)
                        if meta.binding.is_none()
                            && meta.wake.is_none()
                            && !matches!(meta.action, push::contact::BindingAction::Wildcard) =>
                    {
                        self.upstream.begin(
                            upstream::Ingress {
                                flow: id,
                                peer,
                                secure,
                                alive,
                                original_digest: upstream::request_digest(&message),
                                message: message.clone(),
                                push: None,
                                mobile_device: None,
                            },
                            now,
                        )
                    }
                    _ => Err(upstream::Error::Denied),
                };
                let response = match result {
                    Ok(Begin::Pending(_) | Begin::Duplicate) => None,
                    Ok(Begin::Cached(bytes)) => Some(bytes),
                    Err(upstream::Error::Denied) => reject(403, "Forbidden"),
                    Err(upstream::Error::Invalid) => reject(400, "Bad Request"),
                    Err(_) => reject(503, "Service Unavailable"),
                };
                if let Some(bytes) = response {
                    self.send(id, bytes);
                }
            }
        }
        Ok(())
    }

    fn apply(&mut self, event: Event, start: Instant) {
        match event {
            Event::Authorize {
                id,
                revision,
                deadline_ms,
                request,
            } => {
                let deadline = start + Duration::from_millis(deadline_ms);
                if self
                    .policy
                    .submit(id, revision, &request, deadline)
                    .is_err()
                {
                    self.deny(id, revision);
                }
            }
            Event::Response { flow, bytes } => self.send(flow, bytes),
            Event::Committed { .. } => self.committed = self.committed.saturating_add(1),
            Event::Disconnected { .. } => {}
        }
    }

    fn deny(&mut self, id: u64, revision: u64) {
        if let Some(Event::Response { flow, bytes }) = self.upstream.deny(id, revision) {
            self.send(flow, bytes);
        }
    }

    fn service(&mut self, listeners: &WebSocketServers, start: Instant) -> Result<(), Failure> {
        let now = start.elapsed().as_millis() as u64;
        for flow in self.flows.reap() {
            self.disconnected(flow, now)?;
        }
        for _ in 0..32 {
            let Some(event) = listeners.try_recv() else {
                break;
            };
            if let Some(incoming) = self.flows.ingest(event) {
                self.incoming(incoming, now)?;
            }
        }
        let wall = wall_time()?;
        // A rejected or unchanged file never extends the current lease.
        // The only file reader after startup is the dedicated refresh worker.
        if let Some(Ok(candidate)) = self
            .refresh
            .try_recv(wall)
            .map_err(|_| "access credential reader unavailable")?
        {
            let _ = self.upstream.replace_credentials(candidate, wall);
        }
        if wall >= self.refresh_at {
            match self.refresh.request(wall) {
                Ok(()) | Err(secrets::Error::Busy) => {}
                Err(_) => return Err("access credential refresh unavailable".into()),
            }
            self.refresh_at = wall.saturating_add(self.refresh_interval);
        }
        for event in self
            .upstream
            .poll_auth(now, wall)
            .map_err(|_| "access authentication failed")?
        {
            self.apply(event, start);
        }
        for _ in 0..32 {
            let Some(done) = self.policy.try_recv() else {
                break;
            };
            if !done.allow {
                self.deny(done.id, done.revision);
                continue;
            }
            match self
                .upstream
                .approve(done.id, done.revision, now, wall, &self.devices)
            {
                Ok(Some(event)) => self.apply(event, start),
                Ok(None) => {}
                Err(_) => self.deny(done.id, done.revision),
            }
        }
        for event in self
            .upstream
            .poll_network(now, wall, &mut self.registrar, &mut self.devices)
            .map_err(|_| "access transaction processing failed")?
        {
            self.apply(event, start);
        }
        Ok(())
    }
}

pub fn run(
    config: &ksip_config::Config,
    path: &Path,
    runtime: Arc<ksip_runtime::Runtime>,
    initialization: Arc<ksip_runtime::Initialization>,
    stopping: Arc<AtomicBool>,
    logger: &Logger,
) -> Result<(), Failure> {
    let profile = config.access.as_ref().ok_or("missing access profile")?;
    if profile.push.is_some() {
        return Err("mobile push requires an enabled effect journal".into());
    }
    let secret =
        secrets::EnvSecrets::load(profile).map_err(|_| "invalid access secret reference")?;
    let snapshot = secrets::Snapshot::load(path, profile, wall_time()?)
        .map_err(|_| "invalid access credential snapshot")?;
    let refresh_interval = (profile.credential_max_age_seconds / 3).clamp(1, 15);
    let refresh =
        secrets::RefreshWorker::new(path.to_owned(), Arc::new(profile.clone()), wall_time()?)
            .map_err(|_| "access credential reader failed")?;
    let auth = &profile.introspection;
    let adapter = introspection::Adapter::new(
        introspection::Config {
            endpoint: auth.endpoint,
            allowed_endpoints: vec![auth.endpoint],
            path: auth.path.clone(),
            tenant_header: auth.tenant_header.clone(),
            basic_secret_ref: auth.basic_secret_ref.clone(),
            issuer: auth.issuer.clone(),
            audience: auth.audience.clone(),
            timeout: Duration::from_millis(auth.timeout_ms),
            claims_source: introspection::ClaimsSource::Response,
        },
        &secret,
    )
    .map_err(|_| "invalid access introspection settings")?;
    let aors: Vec<_> = profile
        .accounts
        .iter()
        .map(|a| format!("sip:{}@{}", a.upstream_username, config.domain))
        .collect();
    let registrar = Registrar::new(
        ksip_registrar::Limits {
            max_aors: aors.len(),
            ..Default::default()
        },
        &aors.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .map_err(|_| "invalid access accounts")?;
    let upstream = Coordinator::new(
        upstream::Settings {
            domain: config.domain.clone(),
            advertised: profile.advertised,
            upstream: profile.upstream,
            upstream_realm: profile.upstream_realm.clone(),
            capacity: profile.pending_capacity,
            registration_timeout_ms: profile.registration_timeout_ms,
            accounts: profile
                .accounts
                .iter()
                .map(|a| upstream::Account {
                    sip_user: a.sip_user.clone(),
                    identity_user: a.identity_name.clone(),
                    tenant: a.tenant_code.clone(),
                })
                .collect(),
        },
        UdpSocket::bind(config.listen)?,
        adapter,
        snapshot,
    )
    .map_err(|_| "invalid access transaction configuration")?;
    let policy = policy::PolicyWorker::new(policy::Config {
        runtime,
        initialization,
        workers: config.workers,
        capacity: config.queue_capacity,
        domain: config.domain.clone(),
        upstream: profile.upstream,
        grant: true,
    })
    .map_err(|_| "access policy initialization failed")?;
    let mut owner = Owner {
        refresh,
        refresh_interval,
        refresh_at: wall_time()?.saturating_add(refresh_interval),
        upstream,
        policy,
        registrar,
        flows: Registry::default(),
        devices: device::Store::new(profile.pending_capacity)
            .map_err(|_| "invalid device capacity")?,
        sent_failures: 0,
        committed: 0,
    };
    let listeners = WebSocketServers::start(
        config.websocket.as_ref().ok_or("missing access listener")?,
        stopping.clone(),
        Arc::new(AtomicU64::new(1)),
    )?;
    logger.emit(
        Level::Info,
        "SIPWS",
        None,
        "Upstream registrar started",
        &[],
    );
    let start = Instant::now();
    let result = loop {
        if stopping.load(Ordering::Acquire) {
            break Ok(());
        }
        if let Err(error) = owner.service(&listeners, start) {
            break Err(error);
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    stopping.store(true, Ordering::Release);
    listeners.join();
    logger.emit(
        Level::Info,
        "SIPWS",
        None,
        "Upstream registrar stopped",
        &[
            ("committed", owner.committed.into()),
            ("send_errors", owner.sent_failures.into()),
        ],
    );
    result
}
