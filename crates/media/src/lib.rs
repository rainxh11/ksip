//! Bounded RTPengine NG JSON client and listener-owned session sequencing.
//! `Client::execute` performs blocking UDP I/O and belongs on a bounded worker,
//! never the SIP ingress thread. SDP and peer identifiers are deliberately not
//! exposed through Debug implementations or error messages.
pub mod negotiation;
use negotiation::{Codec, Policy, Transport};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const MAX_SDP: usize = 4096;
const MAX_PACKET: usize = 16384;
const MAX_SESSIONS: usize = 256;
const MAX_FORK_TAGS: usize = 8;
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub endpoint: SocketAddr,
    pub relay_ip: IpAddr,
    pub port_min: u16,
    pub port_max: u16,
    pub timeout_ms: u64,
    pub max_sessions: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Conflict,
    Pending,
    Indeterminate,
    Unavailable,
    RemoteError,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Offer,
    Answer,
    Delete,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub revision: u64,
    pub generation: u64,
    pub call_id: String,
    pub from_tag: String,
    pub to_tag: Option<String>,
    pub action: Action,
    pub sdp: Vec<u8>,
    pub source_ip: IpAddr,
}
#[derive(Clone)]
pub struct Completion {
    pub id: u64,
    pub revision: u64,
    pub generation: u64,
    pub action: Action,
    pub result: Result<Option<Vec<u8>>, Error>,
    token: u64,
    unsent: bool,
}
impl Completion {
    /// Whether this operation is known not to have reached the relay.
    pub fn is_unsent(&self) -> bool {
        self.unsent
    }
    /// Create a no-op delete only after the host proves there was no relay effect.
    pub fn proven_unsent_delete(request: &Request) -> Result<Self, Error> {
        if request.action != Action::Delete || !request.sdp.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            id: request.id,
            revision: request.revision,
            generation: request.generation,
            action: Action::Delete,
            result: Ok(None),
            token: 0,
            unsent: true,
        })
    }
}
/// Opaque one-shot worker item; it is deliberately not Clone.
pub struct Job {
    request: Box<Request>,
    token: u64,
    cookie: String,
    config: Config,
    via_branch: Option<String>,
    wire_call_id: Option<String>,
    policy: Option<Policy>,
}
pub enum Begin {
    Dispatch(Job),
    Pending,
    Cached(Completion),
    Deferred,
}
pub struct Finished {
    pub completion: Completion,
    pub next: Option<Job>,
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    call_id: String,
    from_tag: String,
}
struct Record {
    request: Request,
    policy: Option<Policy>,
    token: u64,
    result: Option<Completion>,
    deferred: bool,
}
struct Session {
    records: Vec<Record>,
    to_tag: Option<String>,
    sealed: bool,
}
pub struct Sessions {
    config: Config,
    sessions: HashMap<SessionKey, Session>,
    nonce: u64,
    fork_mode: bool,
}
#[derive(Clone, Copy)]
pub struct Client {
    config: Config,
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() && !ip.is_unspecified() && !ip.is_multicast(),
        IpAddr::V6(_) => false,
    }
}
fn valid_config(c: Config) -> bool {
    private(c.endpoint.ip())
        && private(c.relay_ip)
        && c.endpoint.port() != 0
        && c.port_min >= 1024
        && c.port_min <= c.port_max
        && u32::from(c.port_max) - u32::from(c.port_min) <= 2048
        && (1..=2000).contains(&c.timeout_ms)
        && (1..=MAX_SESSIONS).contains(&c.max_sessions)
}
fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| (33..=126).contains(&b) && b != b' ')
}
fn key(request: &Request) -> SessionKey {
    SessionKey {
        call_id: request.call_id.clone(),
        from_tag: request.from_tag.clone(),
    }
}
fn same_identity(a: &Request, b: &Request) -> bool {
    a.id == b.id && a.revision == b.revision && a.generation == b.generation && a.action == b.action
}
impl Sessions {
    /// Match follow-up work to the transaction that reserved the offer.
    pub fn owns(&self, request: &Request) -> bool {
        self.sessions.get(&key(request)).is_some_and(|session| {
            session.records.iter().any(|record| {
                record.request.action == Action::Offer
                    && record.request.id == request.id
                    && record.request.generation == request.generation
            })
        })
    }

    pub fn new(config: Config) -> Result<Self, Error> {
        if !valid_config(config) {
            return Err(Error::Invalid);
        }
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(u64::from(std::process::id()));
        Ok(Self {
            config,
            sessions: HashMap::new(),
            nonce: hasher.finish(),
            fork_mode: false,
        })
    }
    /// Reserve a unique operation before external I/O. Caller handles queue limits.
    pub fn begin(&mut self, request: Request) -> Result<Begin, Error> {
        self.begin_with_policy(request, None)
    }
    /// The opt-in policy is part of the operation identity and validated before send.
    pub fn begin_negotiation(&mut self, request: Request, policy: Policy) -> Result<Begin, Error> {
        self.begin_with_policy(request, Some(policy))
    }
    fn begin_with_policy(
        &mut self,
        request: Request,
        policy: Option<Policy>,
    ) -> Result<Begin, Error> {
        if policy.as_ref().is_some_and(|p| !p.valid()) {
            return Err(Error::Invalid);
        }
        if !safe_id(&request.call_id)
            || !safe_id(&request.from_tag)
            || request.to_tag.as_deref().is_some_and(|t| !safe_id(t))
        {
            return Err(Error::Invalid);
        }
        match request.action {
            Action::Offer if request.to_tag.is_some() => return Err(Error::Invalid),
            Action::Answer if request.to_tag.is_none() => return Err(Error::Invalid),
            Action::Delete if !request.sdp.is_empty() => return Err(Error::Invalid),
            Action::Offer | Action::Answer => {
                if let Some(p) = &policy {
                    let allowed = if request.action == Action::Offer {
                        &[Codec::Pcmu, Codec::Pcma][..]
                    } else {
                        &p.codecs[..]
                    };
                    negotiation::validate(
                        &request.sdp,
                        p.input,
                        &p.trusted_input_addresses,
                        None,
                        allowed,
                        None,
                    )?;
                } else {
                    validate_sdp(&request.sdp, request.source_ip, None, None)?;
                }
            }
            _ => {}
        }
        let k = key(&request);
        if let Some(session) = self.sessions.get(&k) {
            if let Some(record) = session
                .records
                .iter()
                .find(|r| same_identity(&r.request, &request))
            {
                if record.request != request || record.policy != policy {
                    return Err(Error::Conflict);
                }
                return Ok(match &record.result {
                    Some(result) => Begin::Cached(result.clone()),
                    None if record.deferred => Begin::Deferred,
                    None => Begin::Pending,
                });
            }
            if session.records.iter().any(|r| {
                r.request.action == request.action
                    && (!self.fork_mode
                        || request.action == Action::Offer
                        || r.request.to_tag == request.to_tag)
            }) {
                return Err(Error::Conflict);
            }
            if request.action == Action::Offer {
                return Err(Error::Conflict);
            }
            if request.action == Action::Answer {
                if self.fork_mode && session.sealed {
                    return Err(Error::Conflict);
                }
                if self.fork_mode
                    && session
                        .records
                        .iter()
                        .filter(|r| r.request.action == Action::Answer)
                        .count()
                        >= MAX_FORK_TAGS
                {
                    return Err(Error::Capacity);
                }
                if session.records.iter().any(|r| {
                    r.request.action == Action::Delete
                        && (!self.fork_mode
                            || r.request.to_tag.is_none()
                            || r.request.to_tag == request.to_tag)
                }) {
                    return Err(Error::Conflict);
                }
                let offered = session
                    .records
                    .iter()
                    .find(|r| r.request.action == Action::Offer)
                    .and_then(|r| r.result.as_ref());
                if !offered.is_some_and(|r| r.result.is_ok()) {
                    return Err(Error::Pending);
                }
                if policy.is_some() {
                    let offered_sdp = offered
                        .and_then(|c| c.result.as_ref().ok())
                        .and_then(|s| s.as_ref())
                        .ok_or(Error::Conflict)?;
                    let offered_payloads =
                        negotiation::payloads(offered_sdp).ok_or(Error::Conflict)?;
                    let answer_payloads =
                        negotiation::payloads(&request.sdp).ok_or(Error::Invalid)?;
                    if answer_payloads
                        .iter()
                        .any(|p| !offered_payloads.contains(p))
                    {
                        return Err(Error::Invalid);
                    }
                }
            }
            if !self.fork_mode
                && request.action == Action::Delete
                && request
                    .to_tag
                    .as_ref()
                    .is_some_and(|tag| session.to_tag.as_ref().is_some_and(|known| known != tag))
            {
                return Err(Error::Conflict);
            }
            if self.fork_mode && request.action == Action::Delete {
                match &request.to_tag {
                    Some(tag)
                        if !session.records.iter().any(|r| {
                            r.request.action == Action::Answer
                                && r.request.to_tag.as_ref() == Some(tag)
                        }) =>
                    {
                        return Err(Error::Conflict);
                    }
                    None if !session.sealed
                        || session
                            .records
                            .iter()
                            .filter(|r| r.request.action == Action::Answer)
                            .any(|answer| {
                                !session.records.iter().any(|delete| {
                                    delete.request.action == Action::Delete
                                        && delete.request.to_tag == answer.request.to_tag
                                        && delete
                                            .result
                                            .as_ref()
                                            .is_some_and(|result| result.result.is_ok())
                                })
                            }) =>
                    {
                        return Err(Error::Conflict);
                    }
                    _ => {}
                }
            }
        } else {
            if request.action != Action::Offer {
                return Err(Error::Invalid);
            }
            if self.sessions.len() >= self.config.max_sessions {
                return Err(Error::Capacity);
            }
        }
        let token = NEXT_COOKIE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        let session = self.sessions.entry(k).or_insert_with(|| Session {
            records: Vec::new(),
            to_tag: None,
            sealed: false,
        });
        let deferred = request.action == Action::Delete
            && session
                .records
                .iter()
                .any(|r| r.result.is_none() && !r.deferred);
        session.records.push(Record {
            request: request.clone(),
            policy: policy.clone(),
            token,
            result: None,
            deferred,
        });
        if deferred {
            Ok(Begin::Deferred)
        } else {
            Ok(Begin::Dispatch(Job {
                request: Box::new(request),
                token,
                cookie: format!("k{:016x}{token:016x}", self.nonce),
                config: self.config,
                via_branch: None,
                wire_call_id: None,
                policy,
            }))
        }
    }
    /// Record every worker result even if the SIP revision went stale. A deferred
    /// delete is emitted only after all earlier operations have finished.
    pub fn finish(&mut self, completion: Completion) -> Option<Finished> {
        let session = self
            .sessions
            .values_mut()
            .find(|s| s.records.iter().any(|r| r.token == completion.token))?;
        let index = session
            .records
            .iter()
            .position(|r| r.token == completion.token)?;
        let record = &mut session.records[index];
        if record.result.is_some()
            || record.deferred
            || record.request.id != completion.id
            || record.request.revision != completion.revision
            || record.request.generation != completion.generation
            || record.request.action != completion.action
        {
            return None;
        }
        if record.request.action == Action::Answer && completion.result.is_ok() {
            session.to_tag = record.request.to_tag.clone();
        }
        record.result = Some(completion.clone());
        let mut next = None;
        if !session
            .records
            .iter()
            .any(|r| r.result.is_none() && !r.deferred)
            && let Some(record) = session
                .records
                .iter_mut()
                .find(|r| r.deferred && r.result.is_none())
        {
            record.deferred = false;
            next = Some(Job {
                request: Box::new(record.request.clone()),
                token: record.token,
                cookie: format!("k{:016x}{:016x}", self.nonce, record.token),
                config: self.config,
                via_branch: None,
                wire_call_id: None,
                policy: record.policy.clone(),
            });
        }
        Some(Finished { completion, next })
    }
    /// Free state only after a confirmed delete; indeterminate effects remain pinned.
    pub fn forget_deleted(&mut self, call_id: &str, from_tag: &str) -> bool {
        let k = SessionKey {
            call_id: call_id.into(),
            from_tag: from_tag.into(),
        };
        if self.sessions.get(&k).is_some_and(|s| {
            s.records.iter().any(|r| {
                r.request.action == Action::Delete
                    && (!self.fork_mode || (s.sealed && r.request.to_tag.is_none()))
                    && r.result.as_ref().is_some_and(|c| c.result.is_ok())
            })
        }) {
            self.sessions.remove(&k);
            true
        } else {
            false
        }
    }
    /// Reclaim only an offer rejected by the worker queue before any send and
    /// only when no other operation or deferred cleanup references the session.
    pub fn forget_unsent(&mut self, call_id: &str, from_tag: &str) -> bool {
        let key = SessionKey {
            call_id: call_id.into(),
            from_tag: from_tag.into(),
        };
        if self.sessions.get(&key).is_some_and(|s| {
            s.records.len() == 1
                && s.records[0].request.action == Action::Offer
                && s.records[0].result.as_ref().is_some_and(|c| c.unsent)
        }) {
            self.sessions.remove(&key);
            true
        } else {
            false
        }
    }
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Whether a call and caller tag already own a session journal entry.
    pub fn contains(&self, call_id: &str, from_tag: &str) -> bool {
        self.sessions.contains_key(&SessionKey {
            call_id: call_id.to_owned(),
            from_tag: from_tag.to_owned(),
        })
    }
}
/// Independent, explicitly identified fork reservations. A branch identity must
/// be stable for every offer, answer and delete belonging to that branch.
/// This API currently retains the strict single-PCMU negotiation profile.
pub struct BranchSessions {
    config: Config,
    branches: HashMap<BranchKey, Sessions>,
    fork_mode: bool,
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct BranchKey {
    call_id: String,
    from_tag: String,
    branch: String,
}
impl BranchSessions {
    pub fn new(config: Config) -> Result<Self, Error> {
        if !valid_config(config) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            config,
            branches: HashMap::new(),
            fork_mode: false,
        })
    }
    /// Opt in to bounded independent To-tag journals and explicit sealing.
    pub fn new_fork(config: Config) -> Result<Self, Error> {
        let mut sessions = Self::new(config)?;
        sessions.fork_mode = true;
        Ok(sessions)
    }
    pub fn begin(&mut self, branch: &str, request: Request) -> Result<Begin, Error> {
        self.begin_with_policy(branch, request, None)
    }
    pub fn begin_negotiation(
        &mut self,
        branch: &str,
        request: Request,
        policy: Policy,
    ) -> Result<Begin, Error> {
        self.begin_with_policy(branch, request, Some(policy))
    }
    fn begin_with_policy(
        &mut self,
        branch: &str,
        request: Request,
        policy: Option<Policy>,
    ) -> Result<Begin, Error> {
        if !safe_id(branch) || !safe_id(&request.call_id) || !safe_id(&request.from_tag) {
            return Err(Error::Invalid);
        }
        let key = BranchKey {
            call_id: request.call_id.clone(),
            from_tag: request.from_tag.clone(),
            branch: branch.to_owned(),
        };
        if !self.branches.contains_key(&key) {
            if request.action != Action::Offer {
                return Err(Error::Invalid);
            }
            if self.branches.len() >= self.config.max_sessions {
                return Err(Error::Capacity);
            }
            let mut session = Sessions::new(self.config)?;
            session.fork_mode = self.fork_mode;
            let mut result = session.begin_with_policy(request, policy)?;
            if let Begin::Dispatch(job) = &mut result {
                job.via_branch = Some(branch.to_owned());
                if self.fork_mode {
                    job.wire_call_id = Some(format!("ksip-fork-{branch}"));
                }
            }
            self.branches.insert(key, session);
            return Ok(result);
        }
        let mut result = self
            .branches
            .get_mut(&key)
            .ok_or(Error::Invalid)?
            .begin_with_policy(request, policy)?;
        if let Begin::Dispatch(job) = &mut result {
            job.via_branch = Some(branch.to_owned());
            if self.fork_mode {
                job.wire_call_id = Some(format!("ksip-fork-{branch}"));
            }
        }
        Ok(result)
    }
    /// A late completion is recorded in its original branch, and any deferred
    /// cleanup retains that same relay branch identity.
    pub fn finish(&mut self, completion: Completion) -> Option<Finished> {
        for (key, session) in &mut self.branches {
            if let Some(mut finished) = session.finish(completion.clone()) {
                if let Some(job) = &mut finished.next {
                    job.via_branch = Some(key.branch.clone());
                    if self.fork_mode {
                        job.wire_call_id = Some(format!("ksip-fork-{}", key.branch));
                    }
                }
                return Some(finished);
            }
        }
        None
    }
    /// Only a confirmed delete or definitely unsent offer releases a branch.
    pub fn forget(&mut self, call_id: &str, from_tag: &str, branch: &str) -> bool {
        let key = BranchKey {
            call_id: call_id.to_owned(),
            from_tag: from_tag.to_owned(),
            branch: branch.to_owned(),
        };
        let removable = self.branches.get_mut(&key).is_some_and(|s| {
            s.forget_deleted(call_id, from_tag) || s.forget_unsent(call_id, from_tag)
        });
        if removable {
            self.branches.remove(&key);
        }
        removable
    }
    pub fn len(&self) -> usize {
        self.branches.len()
    }
    pub fn is_empty(&self) -> bool {
        self.branches.is_empty()
    }

    /// Whether an exact branch still owns a relay journal entry.
    pub fn contains(&self, call_id: &str, from_tag: &str, branch: &str) -> bool {
        self.branches.contains_key(&BranchKey {
            call_id: call_id.to_owned(),
            from_tag: from_tag.to_owned(),
            branch: branch.to_owned(),
        })
    }

    /// Whether any answer for this exact branch and tag has been reserved.
    pub fn has_answer(&self, call_id: &str, from_tag: &str, branch: &str, tag: &str) -> bool {
        self.branches
            .get(&BranchKey {
                call_id: call_id.to_owned(),
                from_tag: from_tag.to_owned(),
                branch: branch.to_owned(),
            })
            .is_some_and(|sessions| {
                sessions
                    .sessions
                    .get(&SessionKey {
                        call_id: call_id.to_owned(),
                        from_tag: from_tag.to_owned(),
                    })
                    .is_some_and(|session| {
                        session.records.iter().any(|record| {
                            record.request.action == Action::Answer
                                && record.request.to_tag.as_deref() == Some(tag)
                        })
                    })
            })
    }

    /// Close admission of additional tags only when the native transaction's
    /// late-response window has elapsed. Existing tag cleanup remains allowed.
    pub fn seal_branch(&mut self, call_id: &str, from_tag: &str, branch: &str) -> bool {
        if !self.fork_mode {
            return false;
        }
        let key = BranchKey {
            call_id: call_id.to_owned(),
            from_tag: from_tag.to_owned(),
            branch: branch.to_owned(),
        };
        let Some(sessions) = self.branches.get_mut(&key) else {
            return false;
        };
        let Some(session) = sessions.sessions.get_mut(&SessionKey {
            call_id: call_id.to_owned(),
            from_tag: from_tag.to_owned(),
        }) else {
            return false;
        };
        session.sealed = true;
        true
    }
}
#[derive(Serialize)]
struct NgRequest<'a> {
    command: &'a str,
    #[serde(rename = "call-id")]
    call_id: &'a str,
    #[serde(rename = "from-tag")]
    from_tag: &'a str,
    #[serde(rename = "to-tag", skip_serializing_if = "Option::is_none")]
    to_tag: Option<&'a str>,
    #[serde(rename = "via-branch", skip_serializing_if = "Option::is_none")]
    via_branch: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sdp: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<[&'a str; 1]>,
    #[serde(rename = "transport protocol", skip_serializing_if = "Option::is_none")]
    transport: Option<&'a str>,
    #[serde(rename = "ICE", skip_serializing_if = "Option::is_none")]
    ice: Option<&'a str>,
    #[serde(rename = "SDES", skip_serializing_if = "Option::is_none")]
    sdes: Option<[&'a str; 1]>,
    #[serde(rename = "rtcp-mux", skip_serializing_if = "Option::is_none")]
    rtcp_mux: Option<[&'a str; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    codec: Option<negotiation::NgCodec<'a>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NgReply {
    result: String,
    sdp: Option<String>,
    #[serde(rename = "error-reason")]
    error_reason: Option<String>,
    warning: Option<String>,
}
impl Client {
    pub fn new(config: Config) -> Result<Self, Error> {
        if !valid_config(config) {
            return Err(Error::Invalid);
        }
        Ok(Self { config })
    }
    /// Exactly one UDP send; any failure after send is indeterminate and never retried.
    pub fn execute(&self, job: Job) -> Completion {
        let (result, unsent) = match self.prepare(&job) {
            Ok((socket, packet)) => (self.exchange(&job, socket, &packet), false),
            Err(error) => (Err(error), true),
        };
        Completion {
            id: job.request.id,
            revision: job.request.revision,
            generation: job.request.generation,
            action: job.request.action,
            result,
            token: job.token,
            unsent,
        }
    }
    /// Turn a worker-queue rejection into a definite unsent result. Do not call
    /// this after the job has been handed to a worker.
    pub fn fail_unsent(job: Job) -> Completion {
        Completion {
            id: job.request.id,
            revision: job.request.revision,
            generation: job.request.generation,
            action: job.request.action,
            result: Err(Error::Unavailable),
            token: job.token,
            unsent: true,
        }
    }
    fn prepare(&self, job: &Job) -> Result<(UdpSocket, Vec<u8>), Error> {
        if self.config != job.config {
            return Err(Error::Invalid);
        }
        let command = match job.request.action {
            Action::Offer => "offer",
            Action::Answer => "answer",
            Action::Delete => "delete",
        };
        let sdp = if job.request.action == Action::Delete {
            None
        } else {
            Some(std::str::from_utf8(&job.request.sdp).map_err(|_| Error::Invalid)?)
        };
        let body = serde_json::to_vec(&NgRequest {
            command,
            call_id: job.wire_call_id.as_deref().unwrap_or(&job.request.call_id),
            from_tag: &job.request.from_tag,
            to_tag: job.request.to_tag.as_deref(),
            via_branch: job.via_branch.as_deref(),
            sdp,
            flags: (job.request.action == Action::Delete).then_some(["fast"]),
            transport: job
                .policy
                .as_ref()
                .filter(|_| job.request.action != Action::Delete)
                .map(|p| p.protocol()),
            ice: job
                .policy
                .as_ref()
                .filter(|_| job.request.action != Action::Delete)
                .map(|p| p.ice()),
            sdes: job
                .policy
                .as_ref()
                .filter(|p| job.request.action != Action::Delete && p.output == Transport::WebRtc)
                .map(|_| ["off"]),
            rtcp_mux: job
                .policy
                .as_ref()
                .filter(|_| job.request.action != Action::Delete)
                .map(|p| {
                    if p.output == Transport::WebRtc {
                        ["require"]
                    } else {
                        ["demux"]
                    }
                }),
            codec: job
                .policy
                .as_ref()
                .filter(|_| job.request.action == Action::Offer)
                .map(|p| p.codec()),
        })
        .map_err(|_| Error::Invalid)?;
        let mut packet = job.cookie.as_bytes().to_vec();
        packet.push(b' ');
        packet.extend(body);
        if packet.len() > MAX_PACKET {
            return Err(Error::Invalid);
        }
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .map_err(|_| Error::Unavailable)?;
        socket
            .connect(self.config.endpoint)
            .map_err(|_| Error::Unavailable)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(self.config.timeout_ms)))
            .map_err(|_| Error::Unavailable)?;
        Ok((socket, packet))
    }
    fn exchange(
        &self,
        job: &Job,
        socket: UdpSocket,
        packet: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        // Once a send is attempted, retain the reservation even on an error:
        // callers cannot safely infer the relay's state from a failed send.
        let n = socket.send(packet).map_err(|_| Error::Indeterminate)?;
        if n != packet.len() {
            return Err(Error::Indeterminate);
        }
        let mut response = vec![0u8; MAX_PACKET + 1];
        let n = socket
            .recv(&mut response)
            .map_err(|_| Error::Indeterminate)?;
        if n > MAX_PACKET {
            return Err(Error::Indeterminate);
        }
        let prefix = format!("{} ", job.cookie);
        let body = response[..n]
            .strip_prefix(prefix.as_bytes())
            .ok_or(Error::Indeterminate)?;
        let reply: NgReply = serde_json::from_slice(body).map_err(|_| Error::Indeterminate)?;
        if reply.warning.as_ref().is_some_and(|s| s.len() > 256) {
            return Err(Error::Indeterminate);
        }
        if reply.result != "ok" {
            return if reply.result == "error"
                && reply.sdp.is_none()
                && reply
                    .error_reason
                    .as_ref()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 256)
            {
                Err(Error::RemoteError)
            } else {
                Err(Error::Indeterminate)
            };
        }
        if reply.error_reason.is_some() {
            return Err(Error::Indeterminate);
        }
        if job.request.action == Action::Delete {
            if reply.sdp.is_some() {
                return Err(Error::Indeterminate);
            }
            return Ok(None);
        }
        let rewritten = reply.sdp.ok_or(Error::Indeterminate)?.into_bytes();
        if let Some(policy) = &job.policy {
            negotiation::validate_relay_output(
                &rewritten,
                policy,
                self.config.relay_ip,
                (self.config.port_min, self.config.port_max),
                job.request.source_ip,
                &job.request.sdp,
            )
        } else {
            validate_sdp(
                &rewritten,
                self.config.relay_ip,
                Some((self.config.port_min, self.config.port_max)),
                Some(job.request.source_ip),
            )
        }
        .map_err(|_| Error::Indeterminate)?;
        Ok(Some(rewritten))
    }
}

/// Strict synthetic single-audio PCMU SDP. All connection addresses are bound
/// to the authenticated SIP peer (input) or configured relay (output).
pub fn validate_sdp(
    bytes: &[u8],
    expected_ip: IpAddr,
    ports: Option<(u16, u16)>,
    original_ip: Option<IpAddr>,
) -> Result<(), Error> {
    if bytes.is_empty()
        || bytes.len() > MAX_SDP
        || !private(expected_ip)
        || !bytes.ends_with(b"\r\n")
        || bytes.iter().any(|b| *b == 0 || *b >= 127)
    {
        return Err(Error::Invalid);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
    let mut seen_v = false;
    let mut seen_o = false;
    let mut seen_s = false;
    let mut seen_t = false;
    let mut seen_c = false;
    let mut seen_m = false;
    for line in text.split_terminator("\r\n") {
        if line.len() > 512 || line.bytes().any(|b| b < 32 || b == 127) {
            return Err(Error::Invalid);
        }
        if line == "v=0" {
            if seen_v {
                return Err(Error::Invalid);
            }
            seen_v = true;
        } else if let Some(value) = line.strip_prefix("o=") {
            if seen_o {
                return Err(Error::Invalid);
            }
            seen_o = true;
            let p: Vec<_> = value.split_ascii_whitespace().collect();
            if p.len() != 6 || p[3] != "IN" || p[4] != "IP4" {
                return Err(Error::Invalid);
            }
            let ip = p[5].parse::<IpAddr>().map_err(|_| Error::Invalid)?;
            if ip != expected_ip && Some(ip) != original_ip {
                return Err(Error::Invalid);
            }
        } else if let Some(value) = line.strip_prefix("s=") {
            if seen_s || value.len() > 128 {
                return Err(Error::Invalid);
            }
            seen_s = true;
        } else if line == "t=0 0" {
            if seen_t {
                return Err(Error::Invalid);
            }
            seen_t = true;
        } else if let Some(value) = line.strip_prefix("c=IN IP4 ") {
            if seen_c || value.parse::<IpAddr>().ok() != Some(expected_ip) {
                return Err(Error::Invalid);
            }
            seen_c = true;
        } else if let Some(value) = line.strip_prefix("m=") {
            if seen_m {
                return Err(Error::Invalid);
            }
            seen_m = true;
            let parts: Vec<_> = value.split_ascii_whitespace().collect();
            if parts.len() != 4 || parts[0] != "audio" || parts[2] != "RTP/AVP" || parts[3] != "0" {
                return Err(Error::Invalid);
            }
            let port = parts[1].parse::<u16>().map_err(|_| Error::Invalid)?;
            if port < 1024 || ports.is_some_and(|(min, max)| port < min || port > max) {
                return Err(Error::Invalid);
            }
        } else if let Some(value) = line.strip_prefix("a=") {
            if !seen_m {
                return Err(Error::Invalid);
            }
            if value.eq_ignore_ascii_case("rtpmap:0 PCMU/8000") || value == "sendrecv" {
                continue;
            }
            if let Some(number) = value
                .strip_prefix("ptime:")
                .or_else(|| value.strip_prefix("maxptime:"))
            {
                if number
                    .parse::<u16>()
                    .ok()
                    .is_none_or(|n| n == 0 || n > 1000)
                {
                    return Err(Error::Invalid);
                }
                continue;
            }
            if let Some(value) = value.strip_prefix("rtcp:") {
                let p: Vec<_> = value.split_ascii_whitespace().collect();
                let port = p
                    .first()
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or(Error::Invalid)?;
                if port < 1024 || ports.is_some_and(|(min, max)| port < min || port > max) {
                    return Err(Error::Invalid);
                }
                if p.len() != 1
                    && !(p.len() == 4
                        && p[1] == "IN"
                        && p[2] == "IP4"
                        && p[3].parse::<IpAddr>().ok() == Some(expected_ip))
                {
                    return Err(Error::Invalid);
                }
                continue;
            }
            return Err(Error::Invalid);
        } else {
            return Err(Error::Invalid);
        }
    }
    if !(seen_v && seen_o && seen_s && seen_t && seen_c && seen_m) {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, thread, time::Duration};
    fn local_private_ip() -> IpAddr {
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect("10.255.255.1:9").unwrap();
        let ip = probe.local_addr().unwrap().ip();
        assert!(private(ip));
        ip
    }
    fn config() -> (Config, UdpSocket) {
        let ip = local_private_ip();
        let daemon = UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap();
        daemon
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        (
            Config {
                endpoint: daemon.local_addr().unwrap(),
                relay_ip: ip,
                port_min: 30000,
                port_max: 30100,
                timeout_ms: 120,
                max_sessions: 2,
            },
            daemon,
        )
    }
    fn sdp(ip: IpAddr, port: u16) -> Vec<u8> {
        format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n").into_bytes()
    }
    fn request(action: Action, id: u64, ip: IpAddr) -> Request {
        Request {
            id,
            revision: 1,
            generation: 1,
            call_id: "call-1".into(),
            from_tag: "caller".into(),
            to_tag: (action == Action::Answer).then(|| "callee".into()),
            action,
            sdp: if action == Action::Delete {
                vec![]
            } else {
                sdp(ip, 12000)
            },
            source_ip: ip,
        }
    }
    fn worker(daemon: UdpSocket, relay: IpAddr, valid_cookie: bool) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut buffer = [0u8; 16384];
            let (n, peer) = daemon.recv_from(&mut buffer).unwrap();
            let request = std::str::from_utf8(&buffer[..n]).unwrap();
            let (cookie, body) = request.split_once(' ').unwrap();
            let value: serde_json::Value = serde_json::from_str(body).unwrap();
            let reply = if value["command"] == "delete" {
                serde_json::json!({"result":"ok"})
            } else {
                serde_json::json!({"result":"ok","sdp":String::from_utf8(sdp(relay,30000)).unwrap()})
            };
            let cookie = if valid_cookie { cookie } else { "wrong" };
            daemon
                .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                .unwrap();
            assert!(daemon.recv_from(&mut buffer).is_err(), "unexpected retry");
        })
    }

    fn successful(job: Job) -> Completion {
        Completion {
            id: job.request.id,
            revision: job.request.revision,
            generation: job.request.generation,
            action: job.request.action,
            result: Ok((job.request.action != Action::Delete).then(|| job.request.sdp.clone())),
            token: job.token,
            unsent: false,
        }
    }

    #[test]
    fn fork_tags_remain_independent_until_sealed_and_all_cleanup_confirmed() {
        let (config, _daemon) = config();
        let source = config.relay_ip;
        let mut branches = BranchSessions::new_fork(config).unwrap();
        let Begin::Dispatch(offer) = branches
            .begin("branch", request(Action::Offer, 1, source))
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(offer.wire_call_id.as_deref(), Some("ksip-fork-branch"));
        branches.finish(successful(offer)).unwrap();
        assert!(!branches.has_answer("call-1", "caller", "branch", "a"));
        let mut answer_a = request(Action::Answer, 2, source);
        answer_a.to_tag = Some("a".into());
        let mut answer_b = request(Action::Answer, 3, source);
        answer_b.to_tag = Some("b".into());
        let Begin::Dispatch(a) = branches.begin("branch", answer_a.clone()).unwrap() else {
            panic!()
        };
        assert_eq!(a.wire_call_id.as_deref(), Some("ksip-fork-branch"));
        let Begin::Dispatch(b) = branches.begin("branch", answer_b).unwrap() else {
            panic!()
        };
        assert!(branches.has_answer("call-1", "caller", "branch", "a"));
        assert!(!branches.has_answer("call-1", "caller", "other", "a"));
        assert!(!branches.has_answer("call-1", "caller", "branch", "unknown"));
        assert!(matches!(
            branches.begin("branch", answer_a.clone()),
            Ok(Begin::Pending)
        ));
        assert!(matches!(
            branches.begin("branch", request(Action::Delete, 4, source)),
            Err(Error::Conflict)
        ));
        branches.finish(successful(a)).unwrap();
        assert!(matches!(
            branches.begin("branch", answer_a),
            Ok(Begin::Cached(_))
        ));
        let mut delete_a = request(Action::Delete, 5, source);
        delete_a.to_tag = Some("a".into());
        assert!(matches!(
            branches.begin("branch", delete_a),
            Ok(Begin::Deferred)
        ));
        let next = branches.finish(successful(b)).unwrap().next.unwrap();
        assert_eq!(next.via_branch.as_deref(), Some("branch"));
        assert_eq!(next.wire_call_id.as_deref(), Some("ksip-fork-branch"));
        branches.finish(successful(next)).unwrap();
        assert!(!branches.forget("call-1", "caller", "branch"));
        assert!(branches.seal_branch("call-1", "caller", "branch"));
        assert!(matches!(
            branches.begin("branch", request(Action::Delete, 6, source)),
            Err(Error::Conflict)
        ));
        let mut delete_b = request(Action::Delete, 7, source);
        delete_b.to_tag = Some("b".into());
        let Begin::Dispatch(job) = branches.begin("branch", delete_b).unwrap() else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        let Begin::Dispatch(job) = branches
            .begin("branch", request(Action::Delete, 6, source))
            .unwrap()
        else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        assert!(branches.forget("call-1", "caller", "branch"));
    }

    #[test]
    fn fork_tag_quota_and_sealing_fail_closed() {
        let (config, _daemon) = config();
        let source = config.relay_ip;
        let mut branches = BranchSessions::new_fork(config).unwrap();
        let Begin::Dispatch(offer) = branches
            .begin("branch", request(Action::Offer, 1, source))
            .unwrap()
        else {
            panic!()
        };
        branches.finish(successful(offer)).unwrap();
        for id in 0..MAX_FORK_TAGS {
            let mut answer = request(Action::Answer, 10 + id as u64, source);
            answer.to_tag = Some(format!("tag{id}"));
            assert!(matches!(
                branches.begin("branch", answer),
                Ok(Begin::Dispatch(_))
            ));
        }
        let mut excess = request(Action::Answer, 100, source);
        excess.to_tag = Some("excess".into());
        assert!(matches!(
            branches.begin("branch", excess.clone()),
            Err(Error::Capacity)
        ));
        let mut unknown = request(Action::Delete, 101, source);
        unknown.to_tag = Some("unknown".into());
        assert!(matches!(
            branches.begin("branch", unknown),
            Err(Error::Conflict)
        ));
        assert!(branches.seal_branch("call-1", "caller", "branch"));
        assert!(matches!(
            branches.begin("branch", excess),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn fork_journal_accepts_a_late_tag_after_first_tag_cleanup() {
        let (config, _daemon) = config();
        let source = config.relay_ip;
        let mut branches = BranchSessions::new_fork(config).unwrap();
        let Begin::Dispatch(offer) = branches
            .begin("branch", request(Action::Offer, 1, source))
            .unwrap()
        else {
            panic!()
        };
        branches.finish(successful(offer)).unwrap();
        let mut first = request(Action::Answer, 2, source);
        first.to_tag = Some("first".into());
        let Begin::Dispatch(job) = branches.begin("branch", first.clone()).unwrap() else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        let mut changed = first.clone();
        changed.sdp = sdp(source, 13000);
        assert!(matches!(
            branches.begin("branch", changed),
            Err(Error::Conflict)
        ));
        first.id = 3;
        assert!(matches!(
            branches.begin("branch", first),
            Err(Error::Conflict)
        ));
        let mut delete = request(Action::Delete, 4, source);
        delete.to_tag = Some("first".into());
        let Begin::Dispatch(job) = branches.begin("branch", delete).unwrap() else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        assert!(!branches.forget("call-1", "caller", "branch"));
        let mut late = request(Action::Answer, 5, source);
        late.to_tag = Some("late".into());
        let Begin::Dispatch(job) = branches.begin("branch", late).unwrap() else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        assert!(branches.seal_branch("call-1", "caller", "branch"));
        let mut late_delete = request(Action::Delete, 6, source);
        late_delete.to_tag = Some("late".into());
        let Begin::Dispatch(job) = branches.begin("branch", late_delete).unwrap() else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        let Begin::Dispatch(job) = branches
            .begin("branch", request(Action::Delete, 7, source))
            .unwrap()
        else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        assert!(branches.forget("call-1", "caller", "branch"));
    }

    #[test]
    fn indeterminate_fork_answer_is_never_replayed_and_requires_cleanup() {
        let (config, _daemon) = config();
        let source = config.relay_ip;
        let mut branches = BranchSessions::new_fork(config).unwrap();
        let Begin::Dispatch(offer) = branches
            .begin("branch", request(Action::Offer, 1, source))
            .unwrap()
        else {
            panic!()
        };
        branches.finish(successful(offer)).unwrap();
        let mut answer = request(Action::Answer, 2, source);
        answer.to_tag = Some("uncertain".into());
        let Begin::Dispatch(job) = branches.begin("branch", answer.clone()).unwrap() else {
            panic!()
        };
        let mut completion = successful(job);
        completion.result = Err(Error::Indeterminate);
        branches.finish(completion).unwrap();
        assert!(
            matches!(branches.begin("branch", answer.clone()), Ok(Begin::Cached(c)) if c.result == Err(Error::Indeterminate))
        );
        answer.id = 3;
        assert!(matches!(
            branches.begin("branch", answer),
            Err(Error::Conflict)
        ));
        assert!(branches.seal_branch("call-1", "caller", "branch"));
        assert!(matches!(
            branches.begin("branch", request(Action::Delete, 4, source)),
            Err(Error::Conflict)
        ));
        let mut delete = request(Action::Delete, 5, source);
        delete.to_tag = Some("uncertain".into());
        let Begin::Dispatch(job) = branches.begin("branch", delete).unwrap() else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        let Begin::Dispatch(job) = branches
            .begin("branch", request(Action::Delete, 4, source))
            .unwrap()
        else {
            panic!()
        };
        branches.finish(successful(job)).unwrap();
        assert!(branches.forget("call-1", "caller", "branch"));
    }
    #[test]
    fn strict_sdp_bounds_addresses_and_media() {
        let source: IpAddr = "10.2.0.4".parse().unwrap();
        let valid = sdp(source, 12000);
        assert!(validate_sdp(&valid, source, None, None).is_ok());
        let text = String::from_utf8(valid).unwrap();
        for bad in [
            text.replace("c=IN IP4 10.2.0.4", "c=IN IP4 10.2.0.5"),
            text.replace("RTP/AVP 0", "RTP/SAVP 0"),
            text.replace("RTP/AVP 0", "RTP/AVP 0 8"),
            format!("{text}a=candidate:1 1 UDP 1 10.2.0.5 12000 typ host\r\n"),
            format!("{text}m=video 12002 RTP/AVP 0\r\n"),
        ] {
            assert!(validate_sdp(bad.as_bytes(), source, None, None).is_err());
        }
    }
    #[test]
    fn offer_is_correlated_cached_and_never_retried() {
        let (c, daemon) = config();
        let server = worker(daemon, c.relay_ip, true);
        let mut sessions = Sessions::new(c).unwrap();
        let request = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(request.clone()).unwrap() else {
            panic!("missing job")
        };
        assert!(matches!(
            sessions.begin(request.clone()),
            Ok(Begin::Pending)
        ));
        let completion = Client::new(c).unwrap().execute(job);
        assert!(completion.result.is_ok());
        assert!(sessions.finish(completion).unwrap().next.is_none());
        assert!(matches!(sessions.begin(request), Ok(Begin::Cached(_))));
        server.join().unwrap();
    }
    #[test]
    fn bad_cookie_is_indeterminate_and_cached_without_retry() {
        let (c, daemon) = config();
        let server = worker(daemon, c.relay_ip, false);
        let mut sessions = Sessions::new(c).unwrap();
        let request = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(request.clone()).unwrap() else {
            panic!("missing job")
        };
        let completion = Client::new(c).unwrap().execute(job);
        assert!(matches!(completion.result, Err(Error::Indeterminate)));
        sessions.finish(completion).unwrap();
        assert!(matches!(sessions.begin(request), Ok(Begin::Cached(_))));
        server.join().unwrap();
    }
    #[test]
    fn delete_waits_for_inflight_offer_and_is_sent_once_afterward() {
        let (c, daemon) = config();
        let relay = c.relay_ip;
        let server = thread::spawn(move || {
            let mut buf = [0u8; 16384];
            for expected in ["offer", "delete"] {
                let (n, peer) = daemon.recv_from(&mut buf).unwrap();
                let text = std::str::from_utf8(&buf[..n]).unwrap();
                let (cookie, body) = text.split_once(' ').unwrap();
                let value: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(value["command"], expected);
                let reply = if expected == "offer" {
                    serde_json::json!({"result":"ok","sdp":String::from_utf8(sdp(relay,30000)).unwrap()})
                } else {
                    serde_json::json!({"result":"ok"})
                };
                daemon
                    .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                    .unwrap();
            }
            assert!(daemon.recv_from(&mut buf).is_err());
        });
        let mut sessions = Sessions::new(c).unwrap();
        let client = Client::new(c).unwrap();
        let ip = "10.2.0.4".parse().unwrap();
        let Begin::Dispatch(offer) = sessions.begin(request(Action::Offer, 1, ip)).unwrap() else {
            panic!("missing offer")
        };
        assert!(matches!(
            sessions.begin(request(Action::Delete, 2, ip)),
            Ok(Begin::Deferred)
        ));
        let finished = sessions.finish(client.execute(offer)).unwrap();
        let delete = finished.next.unwrap();
        let finished = sessions.finish(client.execute(delete)).unwrap();
        assert!(finished.completion.result.is_ok());
        assert!(sessions.forget_deleted("call-1", "caller"));
        assert!(sessions.is_empty());
        server.join().unwrap();
    }
    fn avp_sdp(ip: IpAddr) -> Vec<u8> {
        format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 12000 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n").into_bytes()
    }
    fn webrtc_sdp(ip: IpAddr) -> Vec<u8> {
        let fingerprint = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        format!("v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=KSIP\r\nc=IN IP4 {ip}\r\nt=0 0\r\nm=audio 12000 UDP/TLS/RTP/SAVPF 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 {fingerprint}\r\na=setup:actpass\r\na=rtcp-mux\r\na=candidate:1 1 UDP 2130706431 {ip} 12000 typ host\r\na=sendrecv\r\n").into_bytes()
    }
    #[test]
    fn negotiation_validates_address_security_and_sdp_limits() {
        let source: IpAddr = "10.2.0.4".parse().unwrap();
        let other: IpAddr = "10.2.0.5".parse().unwrap();
        let codecs = [Codec::Pcmu, Codec::Pcma];
        assert!(
            negotiation::validate(
                &avp_sdp(source),
                Transport::PlainRtp,
                &[source],
                None,
                &codecs,
                None
            )
            .is_ok()
        );
        let valid = webrtc_sdp(source);
        assert!(
            negotiation::validate(&valid, Transport::WebRtc, &[source], None, &codecs, None)
                .is_ok()
        );
        let text = String::from_utf8(valid).unwrap();
        for bad in [
            text.replace(
                "candidate:1 1 UDP 2130706431 10.2.0.4",
                "candidate:1 1 UDP 2130706431 10.2.0.5",
            ),
            text.replace("a=rtcp-mux\r\n", ""),
            text.replace("sha-256", "sha-1"),
            text.replace("RTP/SAVPF 0 8", "RTP/SAVPF 0 8 96"),
            text.replace("c=IN IP4 10.2.0.4", "c=IN IP4 224.0.0.1"),
        ] {
            assert!(
                negotiation::validate(
                    bad.as_bytes(),
                    Transport::WebRtc,
                    &[source],
                    None,
                    &codecs,
                    None
                )
                .is_err()
            );
        }
        let bad_origin = text.replace(
            &format!("o=- 1 1 IN IP4 {source}"),
            "o=- 1 1 IN IP4 invalid",
        );
        assert!(
            negotiation::validate(
                bad_origin.as_bytes(),
                Transport::WebRtc,
                &[source],
                None,
                &codecs,
                None
            )
            .is_err()
        );
        let oversized = format!("{text}{}", "a=x\r\n".repeat(1000));
        assert!(
            negotiation::validate(
                oversized.as_bytes(),
                Transport::WebRtc,
                &[source],
                None,
                &codecs,
                None
            )
            .is_err()
        );
        let nat = text.replace(
            "candidate:1 1 UDP 2130706431 10.2.0.4",
            "candidate:1 1 UDP 2130706431 10.2.0.5",
        );
        assert!(
            negotiation::validate(
                nat.as_bytes(),
                Transport::WebRtc,
                &[source, other],
                None,
                &codecs,
                None
            )
            .is_ok()
        );
    }
    #[test]
    fn negotiation_encodes_policy_and_rejects_unoffered_answer() {
        let (config, daemon) = config();
        let relay = config.relay_ip;
        let server = thread::spawn(move || {
            let mut buf = [0; 16384];
            let (n, peer) = daemon.recv_from(&mut buf).unwrap();
            let (cookie, body) = std::str::from_utf8(&buf[..n])
                .unwrap()
                .split_once(' ')
                .unwrap();
            let value: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(value["via-branch"], "branch-test");
            assert_eq!(value["transport protocol"], "RTP/AVP");
            assert_eq!(value["ICE"], "remove");
            assert_eq!(value["rtcp-mux"], serde_json::json!(["demux"]));
            assert_eq!(
                value["codec"],
                serde_json::json!({"strip":["all"],"except":["PCMA"]})
            );
            let sdp = String::from_utf8(avp_sdp(relay))
                .unwrap()
                .replace("12000", "30000")
                .replace("RTP/AVP 0 8", "RTP/AVP 8")
                .replace("a=rtpmap:0 PCMU/8000\r\n", "");
            let reply = serde_json::json!({"result":"ok","sdp":sdp});
            daemon
                .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                .unwrap();
            assert!(daemon.recv_from(&mut buf).is_err());
        });
        let source = "10.2.0.4".parse().unwrap();
        let mut branches = BranchSessions::new(config).unwrap();
        let mut offer = request(Action::Offer, 1, source);
        offer.sdp = webrtc_sdp(source);
        let policy = Policy {
            input: Transport::WebRtc,
            output: Transport::PlainRtp,
            codecs: vec![Codec::Pcma],
            trusted_input_addresses: vec![source],
        };
        let Begin::Dispatch(job) = branches
            .begin_negotiation("branch-test", offer.clone(), policy.clone())
            .unwrap()
        else {
            panic!("offer")
        };
        let mut conflicting = policy.clone();
        conflicting.codecs = vec![Codec::Pcmu];
        assert!(matches!(
            branches.begin_negotiation("branch-test", offer, conflicting),
            Err(Error::Conflict)
        ));
        assert!(
            branches
                .finish(Client::new(config).unwrap().execute(job))
                .unwrap()
                .completion
                .result
                .is_ok()
        );
        let mut answer = request(Action::Answer, 2, source);
        answer.sdp = avp_sdp(source);
        let answer_policy = Policy {
            input: Transport::PlainRtp,
            output: Transport::WebRtc,
            codecs: vec![Codec::Pcmu, Codec::Pcma],
            trusted_input_addresses: vec![source],
        };
        assert!(matches!(
            branches.begin_negotiation("branch-test", answer, answer_policy),
            Err(Error::Invalid)
        ));
        server.join().unwrap();
    }
    #[test]
    #[ignore = "requires the isolated RTPengine lab"]
    fn real_relay_webrtc_plain_codec_negotiation() {
        let relay: IpAddr = "172.29.92.12".parse().unwrap();
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect(SocketAddr::new(relay, 2223)).unwrap();
        let source = probe.local_addr().unwrap().ip();
        let config = Config {
            endpoint: SocketAddr::new(relay, 2223),
            relay_ip: relay,
            port_min: 30000,
            port_max: 30100,
            timeout_ms: 1000,
            max_sessions: 2,
        };
        let client = Client::new(config).unwrap();
        let mut sessions = BranchSessions::new(config).unwrap();
        for (id, codec, payload, other) in
            [(100, Codec::Pcma, "8", "0"), (200, Codec::Pcmu, "0", "8")]
        {
            let call_id = format!("webrtc-call-{id}");
            let mut offer = request(Action::Offer, id, source);
            offer.call_id = call_id.clone();
            offer.sdp = webrtc_sdp(source);
            let offer_policy = Policy {
                input: Transport::WebRtc,
                output: Transport::PlainRtp,
                codecs: vec![codec],
                trusted_input_addresses: vec![source],
            };
            let Begin::Dispatch(job) = sessions
                .begin_negotiation("branch-w", offer, offer_policy)
                .unwrap()
            else {
                panic!("offer")
            };
            let result = sessions
                .finish(client.execute(job))
                .unwrap()
                .completion
                .result
                .unwrap()
                .unwrap();
            let result = String::from_utf8(result).unwrap();
            assert!(result.contains(&format!("RTP/AVP {payload}\r\n")));
            let mut answer = request(Action::Answer, id + 1, source);
            answer.call_id = call_id.clone();
            answer.sdp = String::from_utf8(avp_sdp(source))
                .unwrap()
                .replace("RTP/AVP 0 8", &format!("RTP/AVP {payload}"))
                .lines()
                .filter(|line| !line.starts_with(&format!("a=rtpmap:{other} ")))
                .map(|line| format!("{line}\r\n"))
                .collect::<String>()
                .into_bytes();
            let answer_policy = Policy {
                input: Transport::PlainRtp,
                output: Transport::WebRtc,
                codecs: vec![codec],
                trusted_input_addresses: vec![source],
            };
            let Begin::Dispatch(job) = sessions
                .begin_negotiation("branch-w", answer, answer_policy)
                .unwrap()
            else {
                panic!("answer")
            };
            let result = sessions
                .finish(client.execute(job))
                .unwrap()
                .completion
                .result
                .unwrap()
                .unwrap();
            let result = String::from_utf8(result).unwrap();
            assert!(result.contains("UDP/TLS/RTP/SAVPF"));
            assert!(result.contains("a=ice-ufrag:"));
            assert!(result.contains("a=fingerprint:sha-256 "));
            let mut delete = request(Action::Delete, id + 2, source);
            delete.call_id = call_id.clone();
            let Begin::Dispatch(job) = sessions.begin("branch-w", delete).unwrap() else {
                panic!("delete")
            };
            assert_eq!(
                sessions
                    .finish(client.execute(job))
                    .unwrap()
                    .completion
                    .result,
                Ok(None)
            );
            assert!(sessions.forget(&call_id, "caller", "branch-w"));
        }
    }
    #[test]
    #[ignore = "requires the isolated RTPengine lab"]
    fn real_relay_branch_cleanup_keeps_sibling_negotiable() {
        let relay: IpAddr = "172.29.92.12".parse().unwrap();
        let probe = UdpSocket::bind("0.0.0.0:0").unwrap();
        probe.connect(SocketAddr::new(relay, 2223)).unwrap();
        let source = probe.local_addr().unwrap().ip();
        let config = Config {
            endpoint: SocketAddr::new(relay, 2223),
            relay_ip: relay,
            port_min: 30000,
            port_max: 30100,
            timeout_ms: 1000,
            max_sessions: 2,
        };
        let client = Client::new(config).unwrap();
        let mut branches = BranchSessions::new(config).unwrap();
        for (branch, id) in [("branch-a", 1), ("branch-b", 2)] {
            let Begin::Dispatch(job) = branches
                .begin(branch, request(Action::Offer, id, source))
                .unwrap()
            else {
                panic!("offer")
            };
            let finished = branches.finish(client.execute(job)).unwrap();
            assert_eq!(
                finished.completion.result.as_ref().map(|s| s.is_some()),
                Ok(true)
            );
        }
        let Begin::Dispatch(delete) = branches
            .begin("branch-a", request(Action::Delete, 3, source))
            .unwrap()
        else {
            panic!("delete a")
        };
        assert_eq!(
            branches
                .finish(client.execute(delete))
                .unwrap()
                .completion
                .result,
            Ok(None)
        );
        assert!(branches.forget("call-1", "caller", "branch-a"));
        let Begin::Dispatch(answer) = branches
            .begin("branch-b", request(Action::Answer, 4, source))
            .unwrap()
        else {
            panic!("answer b")
        };
        assert_eq!(
            branches
                .finish(client.execute(answer))
                .unwrap()
                .completion
                .result
                .as_ref()
                .map(|s| s.is_some()),
            Ok(true)
        );
        let Begin::Dispatch(delete) = branches
            .begin("branch-b", request(Action::Delete, 5, source))
            .unwrap()
        else {
            panic!("delete b")
        };
        assert_eq!(
            branches
                .finish(client.execute(delete))
                .unwrap()
                .completion
                .result,
            Ok(None)
        );
        assert!(branches.forget("call-1", "caller", "branch-b"));
    }
    #[test]
    fn branches_keep_wire_identity_and_independent_cleanup() {
        let (config, daemon) = config();
        let relay = config.relay_ip;
        let server = thread::spawn(move || {
            let mut buf = [0u8; 16384];
            for (command, branch) in [
                ("offer", "branch-a"),
                ("offer", "branch-b"),
                ("delete", "branch-a"),
            ] {
                let (n, peer) = daemon.recv_from(&mut buf).unwrap();
                let (cookie, body) = std::str::from_utf8(&buf[..n])
                    .unwrap()
                    .split_once(' ')
                    .unwrap();
                let value: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(value["command"], command);
                assert_eq!(value["via-branch"], branch);
                let reply = if command == "delete" {
                    serde_json::json!({"result":"ok"})
                } else {
                    serde_json::json!({"result":"ok","sdp":String::from_utf8(sdp(relay,30000)).unwrap()})
                };
                daemon
                    .send_to(format!("{cookie} {reply}").as_bytes(), peer)
                    .unwrap();
            }
        });
        let ip = "10.2.0.4".parse().unwrap();
        let client = Client::new(config).unwrap();
        let mut branches = BranchSessions::new(config).unwrap();
        let Begin::Dispatch(a) = branches
            .begin("branch-a", request(Action::Offer, 1, ip))
            .unwrap()
        else {
            panic!("offer a")
        };
        let Begin::Dispatch(b) = branches
            .begin("branch-b", request(Action::Offer, 2, ip))
            .unwrap()
        else {
            panic!("offer b")
        };
        assert!(matches!(
            branches.begin("branch-c", request(Action::Offer, 3, ip)),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            branches.begin("branch-a", request(Action::Delete, 4, ip)),
            Ok(Begin::Deferred)
        ));
        let delete = branches.finish(client.execute(a)).unwrap().next.unwrap();
        branches.finish(client.execute(b)).unwrap();
        assert!(!branches.forget("call-1", "caller", "branch-b"));
        branches.finish(client.execute(delete)).unwrap();
        assert!(branches.forget("call-1", "caller", "branch-a"));
        assert!(!branches.forget("call-1", "caller", "branch-b"));
        assert_eq!(branches.len(), 1);
        server.join().unwrap();
    }
    #[test]
    fn pre_send_failure_can_be_reclaimed_but_not_before_finish() {
        let (config, _daemon) = config();
        let mut sessions = Sessions::new(config).unwrap();
        let request = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(request).unwrap() else {
            panic!("missing offer")
        };
        assert!(!sessions.forget_unsent("call-1", "caller"));
        // A different valid client configuration fails before opening a socket.
        let other = Config {
            timeout_ms: config.timeout_ms + 1,
            ..config
        };
        let completion = Client::new(other).unwrap().execute(job);
        assert_eq!(completion.result, Err(Error::Invalid));
        sessions.finish(completion).unwrap();
        assert!(sessions.forget_unsent("call-1", "caller"));
        assert!(sessions.is_empty());
    }
    #[test]
    fn ambiguous_send_result_is_not_reclaimed() {
        let (config, daemon) = config();
        let server = worker(daemon, config.relay_ip, false);
        let mut sessions = Sessions::new(config).unwrap();
        let Begin::Dispatch(job) = sessions
            .begin(request(Action::Offer, 1, "10.2.0.4".parse().unwrap()))
            .unwrap()
        else {
            panic!("missing offer")
        };
        let completion = Client::new(config).unwrap().execute(job);
        assert_eq!(completion.result, Err(Error::Indeterminate));
        sessions.finish(completion).unwrap();
        assert!(!sessions.forget_unsent("call-1", "caller"));
        server.join().unwrap();
    }
    #[test]
    fn untrusted_configuration_and_duplicate_conflicts_fail_closed() {
        let (c, _) = config();
        assert!(
            Sessions::new(Config {
                endpoint: "8.8.8.8:2223".parse().unwrap(),
                ..c
            })
            .is_err()
        );
        let mut sessions = Sessions::new(c).unwrap();
        let mut req = request(Action::Offer, 1, "10.2.0.4".parse().unwrap());
        let Begin::Dispatch(job) = sessions.begin(req.clone()).unwrap() else {
            panic!("missing")
        };
        req.sdp = sdp("10.2.0.4".parse().unwrap(), 12002);
        assert!(matches!(sessions.begin(req), Err(Error::Conflict)));
        let c = Client::fail_unsent(job);
        assert!(matches!(c.result, Err(Error::Unavailable)));
        sessions.finish(c).unwrap();
        assert!(!sessions.forget_deleted("call-1", "caller"));
        assert!(sessions.forget_unsent("call-1", "caller"));
    }
}
