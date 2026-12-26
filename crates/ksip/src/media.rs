//! Bounded RTPengine control worker. All session decisions stay on ingress.
mod recovery;
mod webrtc_bridge;
use ksip_media::{
    Action, Begin, BranchSessions, Client, Completion, Config, Error, Job, Request, Sessions,
    negotiation::Policy,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
};

type Identity = (u64, u64, u64, Action);
type Branch = (String, String, String);

#[derive(PartialEq, Eq)]
enum Session {
    Plain(String, String),
    Branch(Branch),
}

/// Listener-owned operation journal. Completion is recorded even after SIP
/// cancellation, so any deferred delete follows the in-flight network effect.
pub struct Coordinator {
    sessions: Sessions,
    branches: BranchSessions,
    worker: Worker,
    identities: HashMap<Identity, Session>,
    pending: HashMap<Identity, Arc<AtomicBool>>,
    fenced: HashSet<Branch>,
    unsent_sessions: HashMap<(String, String), (u64, u64, u64)>,
    unsent_branches: HashMap<Branch, (u64, u64)>,
    rejected_answers: HashSet<(Branch, String, u64, u64)>,
    max_sessions: usize,
    fork_mode: bool,
    webrtc: Option<webrtc_bridge::Bridge>,
}

impl Coordinator {
    pub fn new(settings: ksip_config::MediaConfig) -> Result<Self, Error> {
        Self::with_mode(settings, false, None)
    }

    /// The directory must be a private persistent volume exclusive to this proxy.
    /// Reopening it never sends cleanup commands for calls owned by a prior process.
    pub fn new_durable(
        settings: ksip_config::MediaConfig,
        directory: &Path,
    ) -> Result<Self, Error> {
        if settings.delayed_offer {
            return Err(Error::Invalid);
        }
        Self::with_mode(settings, false, Some(directory))
    }

    /// The count includes historical caller tags still occupying recovery slots.
    pub fn recovered_slots(&self) -> Option<usize> {
        self.worker.recovered_slots
    }

    /// Report the transition to a failed journal once, without exposing paths or SIP data.
    pub fn take_recovery_failure(&mut self) -> bool {
        std::mem::take(&mut self.worker.recovery_failure)
    }

    /// Use the same bounded worker and capacity, with per-To-tag fork journals.
    /// Native owners must retain each branch until its late-response window ends.
    pub fn new_fork(settings: ksip_config::MediaConfig) -> Result<Self, Error> {
        Self::with_mode(settings, true, None)
    }

    fn with_mode(
        settings: ksip_config::MediaConfig,
        fork_mode: bool,
        directory: Option<&Path>,
    ) -> Result<Self, Error> {
        let config = Config {
            endpoint: settings.endpoint,
            relay_ip: settings.relay_ip,
            port_min: settings.port_min,
            port_max: settings.port_max,
            timeout_ms: 1_000,
            max_sessions: 256,
        };
        Ok(Self {
            sessions: Sessions::new(config)?,
            branches: if fork_mode {
                BranchSessions::new_fork(config)?
            } else {
                BranchSessions::new(config)?
            },
            worker: Worker::with_recovery(config, directory)?,
            identities: HashMap::new(),
            pending: HashMap::new(),
            fenced: HashSet::new(),
            unsent_sessions: HashMap::new(),
            unsent_branches: HashMap::new(),
            rejected_answers: HashSet::new(),
            max_sessions: config.max_sessions,
            fork_mode,
            webrtc: None,
        })
    }

    /// Fixed media addresses are operator-approved; signaling authorization remains native.
    pub fn new_webrtc(
        settings: ksip_config::MediaConfig,
        ingress: std::net::IpAddr,
        browser: std::net::IpAddr,
        pbx: std::net::IpAddr,
    ) -> Result<Self, Error> {
        if [settings.endpoint.ip(), settings.relay_ip]
            .iter()
            .any(|ip| *ip == ingress || *ip == browser || *ip == pbx)
        {
            return Err(Error::Invalid);
        }
        let bridge = webrtc_bridge::Bridge::new(ingress, browser, pbx)?;
        let mut coordinator = Self::with_mode(settings, false, None)?;
        coordinator.webrtc = Some(bridge);
        Ok(coordinator)
    }

    pub fn begin(&mut self, request: Request) -> Result<Vec<Completion>, Error> {
        if self.fork_mode && request.call_id.starts_with("ksip-fork-") {
            return Err(Error::Conflict);
        }
        let policy = self
            .webrtc
            .as_ref()
            .map(|bridge| bridge.policy(&request))
            .transpose()?
            .flatten();
        match policy {
            Some(policy) => self.begin_negotiation(request, policy),
            None => self.begin_plain(request, None),
        }
    }

    /// The ingress owner supplies the native work item while holding serialized
    /// access to the engine. Default mode preserves the configured bridge.
    pub fn begin_native(
        &mut self,
        engine: &mut ksip_transaction::Engine,
        work: &ksip_transaction::MediaWork,
        now: u64,
    ) -> Result<Vec<Completion>, Error> {
        let action = match work.phase {
            ksip_transaction::MediaPhase::Offer => Action::Offer,
            ksip_transaction::MediaPhase::Answer => Action::Answer,
            ksip_transaction::MediaPhase::Delete => Action::Delete,
        };
        let request = Request {
            id: work.id.0,
            revision: work.revision,
            generation: work.generation,
            call_id: work.call_id.clone(),
            from_tag: work.from_tag.clone(),
            to_tag: work.to_tag.clone(),
            action,
            sdp: work.sdp.clone(),
            source_ip: work.source_ip,
        };
        if !self.fork_mode || !engine.fork_media_work(work) {
            if work.seal_branch
                || (work.phase != ksip_transaction::MediaPhase::Delete
                    && !engine.media_work_current(work, now))
            {
                return Err(Error::Conflict);
            }
            return self.begin(request);
        }
        match work.phase {
            ksip_transaction::MediaPhase::Offer if engine.media_work_current(work, now) => {
                self.begin_branch(&work.relay_branch, request)
            }
            ksip_transaction::MediaPhase::Answer => {
                let result = self.begin_fenced_answer(engine, work, request, now);
                if let (Some(tag), Some(parent)) = (&work.to_tag, engine.fork_media_parent(work)) {
                    let branch = (
                        work.call_id.clone(),
                        work.from_tag.clone(),
                        work.relay_branch.clone(),
                    );
                    let key = (branch.clone(), tag.clone(), work.generation, parent.0);
                    if self
                        .branches
                        .has_answer(&branch.0, &branch.1, &branch.2, tag)
                    {
                        self.rejected_answers.remove(&key);
                    } else if matches!(result, Err(Error::Invalid))
                        && engine.media_work_current(work, now)
                        && self.rejected_answers.len() < self.max_sessions * 8
                    {
                        self.rejected_answers.insert(key);
                    }
                }
                result
            }
            ksip_transaction::MediaPhase::Delete if work.seal_branch => {
                self.begin_sealed_cleanup(engine, work, request, now)
            }
            ksip_transaction::MediaPhase::Delete
                if work.to_tag.is_some() && engine.fork_media_cleanup_current(work) =>
            {
                let branch = (
                    work.call_id.clone(),
                    work.from_tag.clone(),
                    work.relay_branch.clone(),
                );
                let key = (
                    branch,
                    work.to_tag.clone().expect("tag checked"),
                    work.generation,
                    engine.fork_media_parent(work).ok_or(Error::Conflict)?.0,
                );
                if self.rejected_answers.remove(&key) {
                    Ok(vec![Completion::proven_unsent_delete(&request)?])
                } else {
                    self.begin_branch(&work.relay_branch, request)
                }
            }
            _ => Err(Error::Conflict),
        }
    }

    /// Start a media negotiation with an explicit host-authorized policy.
    /// The caller must independently authenticate every trusted candidate address.
    pub fn begin_negotiation(
        &mut self,
        request: Request,
        policy: Policy,
    ) -> Result<Vec<Completion>, Error> {
        self.begin_plain(request, Some(policy))
    }

    fn begin_plain(
        &mut self,
        request: Request,
        policy: Option<Policy>,
    ) -> Result<Vec<Completion>, Error> {
        let identity = (
            request.id,
            request.revision,
            request.generation,
            request.action,
        );
        let session = Session::Plain(request.call_id.clone(), request.from_tag.clone());
        self.check_identity(identity, &session)?;
        let key = (request.call_id.clone(), request.from_tag.clone());
        // A queue-rejected offer cannot have allocated media. Keep its bounded
        // owner proof until the native transaction's fresh cleanup consumes it.
        if let Some(owner) = self.unsent_sessions.get(&key) {
            if request.action != Action::Delete
                || (owner.0, owner.1) != (request.id, request.generation)
                || request.revision <= owner.2
            {
                return Err(Error::Conflict);
            }
            let completion = Completion::proven_unsent_delete(&request)?;
            self.unsent_sessions.remove(&key);
            return Ok(vec![completion]);
        }
        if request.action != Action::Offer && !self.sessions.owns(&request) {
            return Err(Error::Conflict);
        }
        if !self.sessions.contains(&request.call_id, &request.from_tag)
            && self.used_slots() >= self.max_sessions
        {
            return Err(Error::Capacity);
        }
        let begin = match policy {
            Some(policy) => self.sessions.begin_negotiation(request, policy)?,
            None => self.sessions.begin(request)?,
        };
        Ok(self.start(identity, session, begin))
    }

    /// Begin an operation using the same worker and quota as ordinary calls.
    pub fn begin_branch(
        &mut self,
        branch: &str,
        request: Request,
    ) -> Result<Vec<Completion>, Error> {
        self.begin_branch_checked(branch, request, false, None)
    }

    /// Like `begin_branch`, with an explicit host-authorized negotiation policy.
    pub fn begin_branch_negotiation(
        &mut self,
        branch: &str,
        request: Request,
        policy: Policy,
    ) -> Result<Vec<Completion>, Error> {
        self.begin_branch_checked(branch, request, false, Some(policy))
    }

    /// A late answer may cross cancellation only while native state still
    /// authorizes this exact operation. Caller serializes this check and send
    /// with native transaction updates on the ingress thread.
    pub fn begin_fenced_answer(
        &mut self,
        engine: &ksip_transaction::Engine,
        work: &ksip_transaction::MediaWork,
        request: Request,
        now: u64,
    ) -> Result<Vec<Completion>, Error> {
        if work.phase != ksip_transaction::MediaPhase::Answer
            || request.action != Action::Answer
            || request.id != work.id.0
            || request.revision != work.revision
            || request.generation != work.generation
            || request.call_id != work.call_id
            || request.from_tag != work.from_tag
            || request.to_tag != work.to_tag
            || request.sdp != work.sdp
            || request.source_ip != work.source_ip
            || !engine.media_work_current(work, now)
        {
            return Err(Error::Conflict);
        }
        self.begin_branch_checked(&work.relay_branch, request, true, None)
    }

    /// Seal and delete an exact native-proven fork branch, either unsent or
    /// past native response retention. Stale work cannot authorize cleanup.
    pub fn begin_sealed_cleanup(
        &mut self,
        engine: &mut ksip_transaction::Engine,
        work: &ksip_transaction::MediaWork,
        request: Request,
        _now: u64,
    ) -> Result<Vec<Completion>, Error> {
        if request.action != Action::Delete
            || request.id != work.id.0
            || request.revision != work.revision
            || request.generation != work.generation
            || request.call_id != work.call_id
            || request.from_tag != work.from_tag
            || request.to_tag != work.to_tag
            || request.sdp != work.sdp
            || request.source_ip != work.source_ip
            || !engine.media_unsent_fork_cleanup_current(work)
        {
            return Err(Error::Conflict);
        }
        let key = (
            work.call_id.clone(),
            work.from_tag.clone(),
            work.relay_branch.clone(),
        );
        if let Some(identity) = self.unsent_branches.get(&key) {
            let parent = engine.fork_media_cleanup_parent(work).unwrap_or(work.id);
            if *identity != (parent.0, work.generation) {
                return Err(Error::Conflict);
            }
            self.unsent_branches.remove(&key);
            return Ok(vec![Completion::proven_unsent_delete(&request)?]);
        }
        if !self.seal_branch(&work.call_id, &work.from_tag, &work.relay_branch) {
            return Err(Error::Invalid);
        }
        self.begin_branch_checked(&work.relay_branch, request, false, None)
    }

    fn begin_branch_checked(
        &mut self,
        branch: &str,
        request: Request,
        allow_fenced: bool,
        policy: Option<Policy>,
    ) -> Result<Vec<Completion>, Error> {
        let identity = (
            request.id,
            request.revision,
            request.generation,
            request.action,
        );
        let key = (
            request.call_id.clone(),
            request.from_tag.clone(),
            branch.to_owned(),
        );
        if self.unsent_branches.contains_key(&key) {
            return Err(Error::Conflict);
        }
        if request.action != Action::Delete && self.fenced.contains(&key) && !allow_fenced {
            return Err(Error::Conflict);
        }
        let session = Session::Branch(key);
        self.check_identity(identity, &session)?;
        if !self
            .branches
            .contains(&request.call_id, &request.from_tag, branch)
            && self.used_slots() >= self.max_sessions
        {
            return Err(Error::Capacity);
        }
        let begin = match policy {
            Some(policy) => self.branches.begin_negotiation(branch, request, policy)?,
            None => self.branches.begin(branch, request)?,
        };
        Ok(self.start(identity, session, begin))
    }

    fn used_slots(&self) -> usize {
        self.sessions.len()
            + self.branches.len()
            + self.unsent_sessions.len()
            + self.unsent_branches.len()
    }

    /// Pin routing/config generations until native plain-media ownership ends,
    /// even when SIP transaction/dialog retention has already expired.
    pub fn plain_generations(&self) -> impl Iterator<Item = u64> + '_ {
        self.sessions
            .generations()
            .chain(self.unsent_sessions.values().map(|owner| owner.1))
    }

    fn check_identity(&self, identity: Identity, session: &Session) -> Result<(), Error> {
        if self
            .identities
            .get(&identity)
            .is_some_and(|old| old != session)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn start(&mut self, identity: Identity, session: Session, begin: Begin) -> Vec<Completion> {
        self.identities.insert(identity, session);
        match begin {
            Begin::Dispatch(job) => {
                let cancel = Arc::new(AtomicBool::new(false));
                if identity.3 != Action::Delete {
                    self.pending.insert(identity, Arc::clone(&cancel));
                }
                self.dispatch(job, cancel)
            }
            Begin::Cached(completion) => {
                self.identities.remove(&identity);
                vec![completion]
            }
            Begin::Pending | Begin::Deferred => Vec::new(),
        }
    }

    /// Prevent new branch effects and cancel its queued offer/answer jobs.
    /// The native transaction owner must also fence its revision before cleanup.
    pub fn fence_branch(&mut self, call_id: &str, from_tag: &str, branch: &str) -> bool {
        if !self.branches.contains(call_id, from_tag, branch) {
            return false;
        }
        let key = (call_id.to_owned(), from_tag.to_owned(), branch.to_owned());
        self.fenced.insert(key.clone());
        for (identity, cancel) in &self.pending {
            if matches!(self.identities.get(identity), Some(Session::Branch(existing)) if existing == &key)
            {
                cancel.store(true, Ordering::Release);
            }
        }
        true
    }

    /// Seal only after native late-response handling has ended for the branch.
    pub fn seal_branch(&mut self, call_id: &str, from_tag: &str, branch: &str) -> bool {
        self.branches.seal_branch(call_id, from_tag, branch)
    }

    pub fn poll(&mut self) -> Result<Vec<Completion>, TryRecvError> {
        let mut completed = Vec::new();
        while let Some((completion, unsent)) = self.worker.try_recv()? {
            completed.extend(self.finish(completion, unsent));
        }
        Ok(completed)
    }

    pub fn cancel_stale(&self, engine: &ksip_transaction::Engine) {
        for ((id, revision, generation, action), cancel) in &self.pending {
            let phase = match action {
                Action::Offer => ksip_transaction::MediaPhase::Offer,
                Action::Answer => ksip_transaction::MediaPhase::Answer,
                Action::Delete => continue,
            };
            if !engine.media_pending(
                ksip_transaction::TransactionId(*id),
                *revision,
                *generation,
                phase,
            ) {
                cancel.store(true, Ordering::Release);
            }
        }
    }

    fn dispatch(&mut self, job: Job, cancel: Arc<AtomicBool>) -> Vec<Completion> {
        match self.worker.submit(job, cancel) {
            Ok(()) => Vec::new(),
            Err(job) => self.finish(Client::fail_unsent(*job), true),
        }
    }

    fn finish(&mut self, completion: Completion, unsent: bool) -> Vec<Completion> {
        let key = (
            completion.id,
            completion.revision,
            completion.generation,
            completion.action,
        );
        let unsent_plain_offer = completion.action == Action::Offer
            && unsent
            && completion.is_unsent()
            && matches!(self.identities.get(&key), Some(Session::Plain(..)));
        let finished = match self.identities.get(&key) {
            Some(Session::Plain(..)) => self.sessions.finish(completion),
            Some(Session::Branch(..)) => self.branches.finish(completion),
            None => None,
        };
        let Some(finished) = finished else {
            return Vec::new();
        };
        let completion = finished.completion;
        self.pending.remove(&key);
        if let Some(session) = self.identities.remove(&key) {
            match session {
                Session::Plain(call_id, from_tag) => {
                    if completion.action == Action::Delete && completion.result.is_ok() {
                        self.sessions.forget_deleted(&call_id, &from_tag);
                    } else if completion.action == Action::Offer
                        && unsent
                        && self.sessions.forget_unsent(&call_id, &from_tag)
                    {
                        self.unsent_sessions.insert(
                            (call_id, from_tag),
                            (completion.id, completion.generation, completion.revision),
                        );
                    }
                }
                Session::Branch((call_id, from_tag, branch)) => {
                    if ((completion.action == Action::Delete && completion.result.is_ok())
                        || (completion.action == Action::Offer && unsent))
                        && self.branches.forget(&call_id, &from_tag, &branch)
                    {
                        let key = (call_id, from_tag, branch);
                        self.fenced.remove(&key);
                        if self.fork_mode && completion.action == Action::Offer && unsent {
                            self.unsent_branches
                                .insert(key, (completion.id, completion.generation));
                        }
                    }
                }
            }
        }
        let mut completed = vec![completion];
        if let Some(job) = finished.next {
            if unsent_plain_offer {
                // Sessions only defers deletes. Its exact one-shot job token
                // proves ownership; no answer can precede an unsent offer.
                let mut cleanup = Client::fail_unsent(job);
                if cleanup.action == Action::Delete {
                    cleanup.result = Ok(None);
                }
                completed.extend(self.finish(cleanup, true));
            } else {
                completed.extend(self.dispatch(job, Arc::new(AtomicBool::new(false))));
            }
        }
        completed
    }
}

const CAPACITY: usize = 32;

pub struct Worker {
    sender: Option<SyncSender<(Job, Arc<AtomicBool>)>>,
    receiver: Receiver<WorkerResult>,
    recovered_slots: Option<usize>,
    recovery_failure: bool,
    thread: Option<JoinHandle<()>>,
    outstanding: usize,
    stopping: Arc<AtomicBool>,
}

struct WorkerResult {
    completion: Completion,
    recovery_failed: bool,
}

impl Worker {
    pub fn new(config: Config) -> Result<Self, ksip_media::Error> {
        Self::with_recovery(config, None)
    }

    fn with_recovery(config: Config, directory: Option<&Path>) -> Result<Self, Error> {
        let client = Client::new(config)?;
        let mut journal = directory
            .map(|path| recovery::Journal::open(path, config))
            .transpose()?;
        let recovered_slots = journal.as_ref().map(recovery::Journal::retained);
        let (sender, jobs) = mpsc::sync_channel::<(Job, Arc<AtomicBool>)>(CAPACITY);
        let (results, receiver) = mpsc::sync_channel(CAPACITY);
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_stopping = Arc::clone(&stopping);
        let thread = thread::spawn(move || {
            while let Ok((job, cancel)) = jobs.recv() {
                if worker_stopping.load(Ordering::Relaxed) {
                    break;
                }
                let mut recovery_failed = false;
                let completion = if cancel.load(Ordering::Acquire) {
                    Client::fail_unsent(job)
                } else if let Some(journal) = &mut journal {
                    let was_failed = journal.failed();
                    let completion = journal.execute(&client, job, &cancel);
                    recovery_failed = !was_failed && journal.failed();
                    completion
                } else {
                    client.execute(job)
                };
                if results
                    .send(WorkerResult {
                        completion,
                        recovery_failed,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Self {
            recovered_slots,
            recovery_failure: false,
            sender: Some(sender),
            receiver,
            thread: Some(thread),
            outstanding: 0,
            stopping,
        })
    }

    /// Reserve bounded result capacity before any job can perform network I/O.
    pub fn submit(&mut self, job: Job, cancel: Arc<AtomicBool>) -> Result<(), Box<Job>> {
        if self.outstanding >= CAPACITY {
            return Err(Box::new(job));
        }
        match self
            .sender
            .as_ref()
            .expect("worker active")
            .try_send((job, cancel))
        {
            Ok(()) => {
                self.outstanding += 1;
                Ok(())
            }
            Err(TrySendError::Full((job, _)) | TrySendError::Disconnected((job, _))) => {
                Err(Box::new(job))
            }
        }
    }

    pub fn try_recv(&mut self) -> Result<Option<(Completion, bool)>, TryRecvError> {
        match self.receiver.try_recv() {
            Ok(result) => {
                self.outstanding -= 1;
                self.recovery_failure |= result.recovery_failed;
                let unsent = result.completion.is_unsent();
                Ok(Some((result.completion, unsent)))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn settings() -> ksip_config::MediaConfig {
        ksip_config::MediaConfig {
            endpoint: "172.29.92.12:2223".parse().unwrap(),
            relay_ip: "172.29.92.12".parse::<IpAddr>().unwrap(),
            port_min: 30000,
            port_max: 30100,
            delayed_offer: false,
        }
    }

    fn offer(id: u64, call_id: &str) -> Request {
        Request {
            id,
            revision: 1,
            generation: 1,
            call_id: call_id.into(),
            from_tag: "caller".into(),
            to_tag: None,
            action: Action::Offer,
            sdp: b"v=0\r\no=- 1 1 IN IP4 172.29.92.20\r\ns=KSIP\r\nc=IN IP4 172.29.92.20\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n".to_vec(),
            source_ip: "172.29.92.20".parse().unwrap(),
        }
    }

    fn cleanup(request: &Request) -> Request {
        let mut delete = request.clone();
        delete.revision += 1;
        delete.action = Action::Delete;
        delete.sdp.clear();
        delete
    }

    #[test]
    fn definitely_unsent_plain_cleanup_is_exact_bounded_and_releases_capacity() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        coordinator.max_sessions = 1;
        coordinator.worker.outstanding = CAPACITY;
        let request = offer(1, "ordinary");
        let result = coordinator.begin(request.clone()).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].result, Err(Error::Unavailable));
        assert!(result[0].is_unsent());
        assert!(coordinator.sessions.is_empty());
        assert_eq!(coordinator.used_slots(), 1);
        assert_eq!(coordinator.plain_generations().collect::<Vec<_>>(), vec![1]);
        assert!(matches!(
            coordinator.begin(request.clone()),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            coordinator.begin(offer(2, "other")),
            Err(Error::Capacity)
        ));

        let delete = cleanup(&request);
        for field in 0..5 {
            let mut forged = delete.clone();
            match field {
                0 => forged.id += 1,
                1 => forged.generation += 1,
                2 => forged.from_tag = "other".into(),
                3 => forged.call_id = "other".into(),
                4 => forged.revision = request.revision,
                _ => unreachable!(),
            }
            assert!(matches!(coordinator.begin(forged), Err(Error::Conflict)));
            assert_eq!(coordinator.used_slots(), 1);
        }
        let result = coordinator.begin(delete).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].action, Action::Delete);
        assert_eq!(result[0].result, Ok(None));
        assert!(result[0].is_unsent());
        assert_eq!(coordinator.worker.outstanding, CAPACITY);
        assert!(coordinator.unsent_sessions.is_empty());
        assert_eq!(coordinator.used_slots(), 0);
        assert!(coordinator.plain_generations().next().is_none());
        assert!(coordinator.begin(offer(2, "other")).is_ok());
    }

    #[test]
    fn malformed_unsent_plain_delete_cannot_consume_its_owner_proof() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        coordinator.worker.outstanding = CAPACITY;
        let request = offer(1, "ordinary");
        assert_eq!(coordinator.begin(request.clone()).unwrap().len(), 1);
        let mut delete = cleanup(&request);
        delete.sdp = b"not a delete".to_vec();
        assert!(matches!(coordinator.begin(delete), Err(Error::Invalid)));
        assert_eq!(coordinator.unsent_sessions.len(), 1);
        assert_eq!(
            coordinator.begin(cleanup(&request)).unwrap()[0].result,
            Ok(None)
        );
        assert_eq!(coordinator.used_slots(), 0);
    }

    #[test]
    fn uncertain_plain_offer_is_cached_without_reallocation_or_unsent_proof() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = offer(1, "ordinary");
        let Begin::Dispatch(job) = coordinator.sessions.begin(request.clone()).unwrap() else {
            panic!("expected reservation")
        };
        coordinator.identities.insert(
            (
                request.id,
                request.revision,
                request.generation,
                Action::Offer,
            ),
            Session::Plain(request.call_id.clone(), request.from_tag.clone()),
        );
        let mut completion = Client::fail_unsent(job);
        completion.result = Err(Error::Indeterminate);
        // Model the worker reporting that a send was attempted. This must not
        // authorize a no-op delete even though the synthetic token is unsent.
        assert_eq!(coordinator.finish(completion, false).len(), 1);
        assert!(coordinator.unsent_sessions.is_empty());
        assert_eq!(coordinator.sessions.len(), 1);
        assert_eq!(coordinator.plain_generations().collect::<Vec<_>>(), vec![1]);
        for _ in 0..2 {
            let cached = coordinator.begin(request.clone()).unwrap();
            assert_eq!(cached.len(), 1);
            assert_eq!(cached[0].result, Err(Error::Indeterminate));
            assert_eq!(coordinator.worker.outstanding, 0);
        }
        let mut changed = request.clone();
        changed.revision += 1;
        assert!(matches!(coordinator.begin(changed), Err(Error::Conflict)));
        assert!(matches!(
            coordinator.begin(offer(2, "ordinary")),
            Err(Error::Conflict)
        ));
        let mut forged = cleanup(&request);
        forged.id += 1;
        assert!(matches!(coordinator.begin(forged), Err(Error::Conflict)));
        assert_eq!(coordinator.sessions.len(), 1);
    }

    #[test]
    fn uncertain_plain_delete_retains_reconciliation_reservation_without_retry() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = offer(1, "ordinary");
        let Begin::Dispatch(job) = coordinator.sessions.begin(request.clone()).unwrap() else {
            panic!("expected reservation")
        };
        coordinator.identities.insert(
            (
                request.id,
                request.revision,
                request.generation,
                Action::Offer,
            ),
            Session::Plain(request.call_id.clone(), request.from_tag.clone()),
        );
        let mut completion = Client::fail_unsent(job);
        completion.result = Err(Error::Indeterminate);
        assert_eq!(coordinator.finish(completion, false).len(), 1);

        let delete = cleanup(&request);
        let Begin::Dispatch(job) = coordinator.sessions.begin(delete.clone()).unwrap() else {
            panic!("cleanup must reach relay after an uncertain offer")
        };
        coordinator.identities.insert(
            (
                delete.id,
                delete.revision,
                delete.generation,
                Action::Delete,
            ),
            Session::Plain(delete.call_id.clone(), delete.from_tag.clone()),
        );
        let mut completion = Client::fail_unsent(job);
        completion.result = Err(Error::Indeterminate);
        assert_eq!(coordinator.finish(completion, false).len(), 1);
        assert_eq!(coordinator.used_slots(), 1);
        assert!(coordinator.unsent_sessions.is_empty());
        assert_eq!(
            coordinator.plain_generations().collect::<Vec<_>>(),
            vec![1, 1]
        );
        let cached = coordinator.begin(delete).unwrap();
        assert_eq!(cached.len(), 1);
        assert_eq!(cached[0].result, Err(Error::Indeterminate));
        assert_eq!(coordinator.worker.outstanding, 0);
        assert!(matches!(
            coordinator.begin(offer(2, "ordinary")),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn definitely_unsent_plain_offer_completes_already_deferred_cleanup_without_io() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = offer(1, "ordinary");
        let Begin::Dispatch(job) = coordinator.sessions.begin(request.clone()).unwrap() else {
            panic!("expected reservation")
        };
        coordinator.identities.insert(
            (
                request.id,
                request.revision,
                request.generation,
                Action::Offer,
            ),
            Session::Plain(request.call_id.clone(), request.from_tag.clone()),
        );
        assert!(coordinator.begin(cleanup(&request)).unwrap().is_empty());
        assert_eq!(coordinator.identities.len(), 2);
        assert_eq!(
            coordinator.plain_generations().collect::<Vec<_>>(),
            vec![1, 1]
        );
        let result = coordinator.finish(Client::fail_unsent(job), true);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].action, Action::Offer);
        assert_eq!(result[0].result, Err(Error::Unavailable));
        assert_eq!(result[1].action, Action::Delete);
        assert_eq!(result[1].result, Ok(None));
        assert!(result[1].is_unsent());
        assert_eq!(coordinator.worker.outstanding, 0);
        assert_eq!(coordinator.used_slots(), 0);
        assert!(coordinator.identities.is_empty());
        assert!(coordinator.plain_generations().next().is_none());
    }

    #[test]
    fn uncertain_plain_offer_cannot_suppress_deferred_relay_cleanup() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = offer(1, "ordinary");
        let Begin::Dispatch(job) = coordinator.sessions.begin(request.clone()).unwrap() else {
            panic!("expected reservation")
        };
        coordinator.identities.insert(
            (
                request.id,
                request.revision,
                request.generation,
                Action::Offer,
            ),
            Session::Plain(request.call_id.clone(), request.from_tag.clone()),
        );
        assert!(coordinator.begin(cleanup(&request)).unwrap().is_empty());
        coordinator.worker.outstanding = CAPACITY;
        let mut completion = Client::fail_unsent(job);
        completion.result = Err(Error::Indeterminate);
        let result = coordinator.finish(completion, false);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].result, Err(Error::Indeterminate));
        assert_eq!(result[1].action, Action::Delete);
        assert_eq!(result[1].result, Err(Error::Unavailable));
        assert_eq!(coordinator.used_slots(), 1);
        assert!(coordinator.unsent_sessions.is_empty());
    }

    #[test]
    fn plain_generation_retention_uses_native_sessions_and_excludes_branch_ownership() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let mut plain = offer(1, "ordinary");
        plain.generation = 7;
        let Begin::Dispatch(job) = coordinator.sessions.begin(plain.clone()).unwrap() else {
            panic!("expected reservation")
        };
        let mut branch = offer(2, "fork");
        branch.generation = 9;
        assert!(matches!(
            coordinator.branches.begin("branch-a", branch),
            Ok(Begin::Dispatch(_))
        ));
        // The journal is authoritative even without a live host operation ID.
        assert!(coordinator.identities.is_empty());
        assert_eq!(coordinator.plain_generations().collect::<Vec<_>>(), vec![7]);
        coordinator
            .sessions
            .finish(Client::fail_unsent(job))
            .unwrap();
        assert_eq!(coordinator.plain_generations().collect::<Vec<_>>(), vec![7]);
        assert!(
            coordinator
                .sessions
                .forget_unsent(&plain.call_id, &plain.from_tag)
        );
        assert!(coordinator.plain_generations().next().is_none());
        assert_eq!(coordinator.branches.len(), 1);
    }

    #[test]
    fn plain_followups_cannot_cross_transaction_or_generation() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let original = offer(11, "collision");
        assert!(matches!(
            coordinator.sessions.begin(original.clone()),
            Ok(Begin::Dispatch(_))
        ));
        for action in [Action::Answer, Action::Delete] {
            let mut request = original.clone();
            request.action = action;
            request.to_tag = Some("callee".into());
            if action == Action::Delete {
                request.sdp.clear();
            }
            request.id = 12;
            assert!(matches!(
                coordinator.begin(request.clone()),
                Err(Error::Conflict)
            ));
            request.id = 11;
            request.generation = 2;
            assert!(matches!(coordinator.begin(request), Err(Error::Conflict)));
        }
        assert!(coordinator.sessions.contains("collision", "caller"));
    }

    #[test]
    fn negotiated_media_requires_trusted_input_and_uses_the_bounded_worker() {
        use ksip_media::negotiation::{Codec, Transport};
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = offer(1, "negotiation");
        let mut policy = Policy {
            input: Transport::PlainRtp,
            output: Transport::WebRtc,
            codecs: vec![Codec::Pcmu],
            trusted_input_addresses: vec!["172.29.92.21".parse().unwrap()],
        };
        assert!(matches!(
            coordinator.begin_negotiation(request.clone(), policy.clone()),
            Err(Error::Invalid)
        ));
        assert!(coordinator.sessions.is_empty());
        policy.trusted_input_addresses = vec![request.source_ip];
        coordinator.worker.outstanding = CAPACITY;
        let result = coordinator.begin_negotiation(request, policy).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].result, Err(Error::Unavailable));
        assert!(coordinator.sessions.is_empty());
    }

    #[test]
    fn webrtc_bridge_is_opt_in_and_checks_native_source_before_dispatch() {
        let mut coordinator = Coordinator::new_webrtc(
            settings(),
            "172.29.92.21".parse().unwrap(),
            "172.29.92.20".parse().unwrap(),
            "172.29.92.11".parse().unwrap(),
        )
        .unwrap();
        let mut request = offer(1, "webrtc");
        // The ordinary plain SDP and wrong signaling IP cannot enter the bridge.
        assert!(matches!(
            coordinator.begin(request.clone()),
            Err(Error::Invalid)
        ));
        request.source_ip = "172.29.92.21".parse().unwrap();
        assert!(matches!(
            coordinator.begin(request.clone()),
            Err(Error::Invalid)
        ));
        assert!(coordinator.sessions.is_empty());
        let fingerprint = vec!["AB"; 32].join(":");
        request.sdp = format!("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 172.29.92.20\r\nm=audio 12000 UDP/TLS/RTP/SAVPF 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 {fingerprint}\r\na=setup:actpass\r\na=rtcp-mux\r\na=candidate:1 1 udp 1 172.29.92.20 12000 typ host generation 0 network-id 1\r\n").into_bytes();
        coordinator.worker.outstanding = CAPACITY;
        let result = coordinator.begin(request).unwrap();
        assert_eq!(result[0].result, Err(Error::Unavailable));
        assert!(coordinator.sessions.is_empty());
        let mut legacy = Coordinator::new(settings()).unwrap();
        legacy.worker.outstanding = CAPACITY;
        let result = legacy.begin(offer(2, "legacy")).unwrap();
        assert_eq!(result[0].result, Err(Error::Unavailable));
    }

    #[test]
    fn negotiated_branch_obeys_existing_fence() {
        use ksip_media::negotiation::{Codec, Transport};
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = offer(1, "negotiation");
        coordinator.fenced.insert((
            request.call_id.clone(),
            request.from_tag.clone(),
            "branch".into(),
        ));
        let policy = Policy {
            input: Transport::PlainRtp,
            output: Transport::WebRtc,
            codecs: vec![Codec::Pcmu],
            trusted_input_addresses: vec![request.source_ip],
        };
        assert!(matches!(
            coordinator.begin_branch_negotiation("branch", request, policy),
            Err(Error::Conflict)
        ));
        assert!(coordinator.branches.is_empty());
    }

    #[test]
    fn ordinary_and_branch_sessions_share_one_admission_limit() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        coordinator.max_sessions = 2;
        assert!(matches!(
            coordinator.sessions.begin(offer(1, "ordinary")),
            Ok(Begin::Dispatch(_))
        ));
        assert!(matches!(
            coordinator.branches.begin("branch-a", offer(2, "fork")),
            Ok(Begin::Dispatch(_))
        ));
        assert!(matches!(
            coordinator.begin(offer(3, "another")),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            coordinator.begin_branch("branch-b", offer(4, "fork")),
            Err(Error::Capacity)
        ));
        assert!(coordinator.begin(offer(1, "ordinary")).unwrap().is_empty());
        assert!(
            coordinator
                .begin_branch("branch-a", offer(2, "fork"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn shared_worker_capacity_failure_does_not_release_another_session() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        assert!(matches!(
            coordinator.sessions.begin(offer(1, "ordinary")),
            Ok(Begin::Dispatch(_))
        ));
        coordinator.worker.outstanding = CAPACITY;
        let completions = coordinator
            .begin_branch("branch-a", offer(2, "fork"))
            .unwrap();
        assert_eq!(completions.len(), 1);
        assert!(completions[0].result.is_err());
        assert!(coordinator.branches.is_empty());
        assert_eq!(coordinator.sessions.len(), 1);
    }

    #[test]
    fn definitely_unsent_fork_tombstone_is_bounded_and_not_forgeable() {
        let mut coordinator = Coordinator::new_fork(settings()).unwrap();
        coordinator.max_sessions = 1;
        coordinator.worker.outstanding = CAPACITY;
        let result = coordinator
            .begin_branch("branch", offer(1, "fork"))
            .unwrap();
        assert_eq!(result.len(), 1);
        assert!(result[0].result.is_err());
        assert!(coordinator.branches.is_empty());
        assert_eq!(coordinator.unsent_branches.len(), 1);
        assert!(matches!(
            coordinator.begin_branch("branch", offer(1, "fork")),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            coordinator.begin(offer(2, "other")),
            Err(Error::Capacity)
        ));
        let mut engine = ksip_transaction::Engine::new(ksip_transaction::Config {
            advertised: "127.0.0.1:5060".parse().unwrap(),
            trusted_ingress: "127.0.0.1:5061".parse().unwrap(),
            upstream: "127.0.0.1:5070".parse().unwrap(),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        });
        let work = ksip_transaction::MediaWork {
            id: ksip_transaction::TransactionId(1),
            revision: 2,
            generation: 1,
            phase: ksip_transaction::MediaPhase::Delete,
            call_id: "fork".into(),
            from_tag: "caller".into(),
            relay_branch: "branch".into(),
            seal_branch: true,
            to_tag: None,
            sdp: Vec::new(),
            source_ip: "172.29.92.20".parse().unwrap(),
        };
        assert!(matches!(
            coordinator.begin_native(&mut engine, &work, 0),
            Err(Error::Conflict)
        ));
        assert_eq!(coordinator.unsent_branches.len(), 1);
    }

    #[test]
    fn uncertain_fork_completion_stays_in_its_journal() {
        let mut coordinator = Coordinator::new_fork(settings()).unwrap();
        let Begin::Dispatch(job) = coordinator
            .branches
            .begin("branch", offer(1, "fork"))
            .unwrap()
        else {
            panic!()
        };
        coordinator.identities.insert(
            (1, 1, 1, Action::Offer),
            Session::Branch(("fork".into(), "caller".into(), "branch".into())),
        );
        assert_eq!(coordinator.finish(Client::fail_unsent(job), false).len(), 1);
        assert_eq!(coordinator.branches.len(), 1);
        assert!(coordinator.unsent_branches.is_empty());
        assert!(matches!(
            coordinator.branches.begin("branch", offer(2, "fork")),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn concurrent_operation_identity_cannot_cross_session_modes_or_branches() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let identity = (1, 1, 1, Action::Offer);
        coordinator.identities.insert(
            identity,
            Session::Branch(("fork".into(), "caller".into(), "first".into())),
        );
        assert!(matches!(
            coordinator.begin(offer(1, "fork")),
            Err(Error::Conflict)
        ));
        assert!(matches!(
            coordinator.begin_branch("second", offer(1, "fork")),
            Err(Error::Conflict)
        ));
        assert!(coordinator.branches.is_empty());
        assert!(coordinator.sessions.is_empty());
    }

    #[test]
    fn fork_mode_seals_before_branch_wide_cleanup() {
        let mut coordinator = Coordinator::new_fork(settings()).unwrap();
        assert!(matches!(
            coordinator.branches.begin("branch", offer(1, "fork")),
            Ok(Begin::Dispatch(_))
        ));
        let mut delete = offer(1, "fork");
        delete.revision = 2;
        delete.action = Action::Delete;
        delete.sdp.clear();
        assert!(matches!(
            coordinator.begin_branch("branch", delete.clone()),
            Err(Error::Conflict)
        ));
        assert!(coordinator.seal_branch("fork", "caller", "branch"));
        assert!(
            coordinator
                .begin_branch("branch", delete)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn fenced_answer_rejects_work_not_owned_by_native_engine() {
        let mut engine = ksip_transaction::Engine::new(ksip_transaction::Config {
            advertised: "127.0.0.1:5060".parse().unwrap(),
            trusted_ingress: "127.0.0.1:5061".parse().unwrap(),
            upstream: "127.0.0.1:5070".parse().unwrap(),
            alternate: None,
            domain: "sip.lab.invalid".into(),
            target_domain: "asterisk-a.invalid".into(),
            max_transactions: 8,
        });
        let mut request = offer(1, "fork");
        request.action = Action::Answer;
        request.to_tag = Some("callee".into());
        let work = ksip_transaction::MediaWork {
            id: ksip_transaction::TransactionId(request.id),
            revision: request.revision,
            generation: request.generation,
            phase: ksip_transaction::MediaPhase::Answer,
            call_id: request.call_id.clone(),
            from_tag: request.from_tag.clone(),
            relay_branch: "branch".into(),
            seal_branch: false,
            to_tag: request.to_tag.clone(),
            sdp: request.sdp.clone(),
            source_ip: request.source_ip,
        };
        let mut coordinator = Coordinator::new_fork(settings()).unwrap();
        assert!(matches!(
            coordinator.begin_fenced_answer(&engine, &work, request, 0),
            Err(Error::Conflict)
        ));
        let mut cleanup = work;
        cleanup.phase = ksip_transaction::MediaPhase::Delete;
        cleanup.seal_branch = true;
        cleanup.to_tag = None;
        cleanup.sdp.clear();
        let mut request = offer(1, "fork");
        request.action = Action::Delete;
        request.sdp.clear();
        assert!(matches!(
            coordinator.begin_sealed_cleanup(&mut engine, &cleanup, request, 0),
            Err(Error::Conflict)
        ));
        assert!(coordinator.branches.is_empty());
    }

    #[test]
    fn fenced_definitely_unsent_branch_is_reclaimed() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let Begin::Dispatch(job) = coordinator
            .branches
            .begin("first", offer(1, "fork"))
            .unwrap()
        else {
            panic!()
        };
        coordinator.identities.insert(
            (1, 1, 1, Action::Offer),
            Session::Branch(("fork".into(), "caller".into(), "first".into())),
        );
        assert!(coordinator.fence_branch("fork", "caller", "first"));
        assert_eq!(coordinator.finish(Client::fail_unsent(job), true).len(), 1);
        assert!(coordinator.branches.is_empty());
        assert!(coordinator.fenced.is_empty());
    }

    #[test]
    fn fenced_branch_keeps_failed_deferred_cleanup_and_preserves_sibling() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let Begin::Dispatch(job) = coordinator
            .branches
            .begin("first", offer(1, "fork"))
            .unwrap()
        else {
            panic!()
        };
        let Begin::Dispatch(_other) = coordinator
            .branches
            .begin("second", offer(2, "fork"))
            .unwrap()
        else {
            panic!()
        };
        let first = (1, 1, 1, Action::Offer);
        let second = (2, 1, 1, Action::Offer);
        coordinator.identities.insert(
            first,
            Session::Branch(("fork".into(), "caller".into(), "first".into())),
        );
        coordinator.identities.insert(
            second,
            Session::Branch(("fork".into(), "caller".into(), "second".into())),
        );
        let first_cancel = Arc::new(AtomicBool::new(false));
        let second_cancel = Arc::new(AtomicBool::new(false));
        coordinator.pending.insert(first, Arc::clone(&first_cancel));
        coordinator
            .pending
            .insert(second, Arc::clone(&second_cancel));
        assert!(!coordinator.fence_branch("other", "caller", "first"));
        assert!(coordinator.fence_branch("fork", "caller", "first"));
        assert!(first_cancel.load(Ordering::Acquire));
        assert!(!second_cancel.load(Ordering::Acquire));
        assert!(matches!(
            coordinator.begin_branch("first", offer(1, "fork")),
            Err(Error::Conflict)
        ));
        let mut delete = offer(1, "fork");
        delete.revision = 2;
        delete.action = Action::Delete;
        delete.sdp.clear();
        assert!(
            coordinator
                .begin_branch("first", delete)
                .unwrap()
                .is_empty()
        );
        coordinator.worker.outstanding = CAPACITY;
        let completions = coordinator.finish(Client::fail_unsent(job), true);
        assert_eq!(completions.len(), 2);
        assert_eq!(completions[1].action, Action::Delete);
        assert!(completions[1].result.is_err());
        assert_eq!(coordinator.fenced.len(), 1);
        assert_eq!(coordinator.branches.len(), 2);
    }

    #[test]
    fn rejects_invalid_sdp_before_dispatch() {
        let mut coordinator = Coordinator::new(settings()).unwrap();
        let request = Request {
            id: 1,
            revision: 1,
            generation: 1,
            call_id: "synthetic".into(),
            from_tag: "caller".into(),
            to_tag: None,
            action: Action::Offer,
            sdp: b"invalid".to_vec(),
            source_ip: "172.29.92.20".parse().unwrap(),
        };
        assert!(coordinator.begin(request).is_err());
        assert!(coordinator.poll().unwrap().is_empty());
    }

    #[test]
    fn fork_profile_reserves_wire_call_id_namespace() {
        let mut coordinator = Coordinator::new_fork(settings()).unwrap();
        assert!(matches!(
            coordinator.begin(offer(1, "ksip-fork-branch")),
            Err(Error::Conflict)
        ));
    }

    #[test]
    fn rejects_unapproved_worker_endpoint() {
        let mut config = settings();
        config.endpoint = "127.0.0.1:2223".parse().unwrap();
        assert!(Coordinator::new(config).is_err());
    }

    #[test]
    fn cancelled_queued_offer_is_definitely_unsent() {
        let config = Config {
            endpoint: settings().endpoint,
            relay_ip: settings().relay_ip,
            port_min: 30000,
            port_max: 30100,
            timeout_ms: 100,
            max_sessions: 1,
        };
        let mut sessions = Sessions::new(config).unwrap();
        let sdp = b"v=0\r\no=- 1 1 IN IP4 172.29.92.20\r\ns=KSIP\r\nc=IN IP4 172.29.92.20\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n".to_vec();
        let request = Request {
            id: 1,
            revision: 1,
            generation: 1,
            call_id: "call".into(),
            from_tag: "from".into(),
            to_tag: None,
            action: Action::Offer,
            sdp,
            source_ip: "172.29.92.20".parse().unwrap(),
        };
        let Begin::Dispatch(job) = sessions.begin(request).unwrap() else {
            panic!("expected job")
        };
        let mut worker = Worker::new(config).unwrap();
        assert!(worker.submit(job, Arc::new(AtomicBool::new(true))).is_ok());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            if let Some((completion, unsent)) = worker.try_recv().unwrap() {
                assert!(unsent);
                assert!(completion.result.is_err());
                sessions.finish(completion).unwrap();
                assert!(sessions.forget_unsent("call", "from"));
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
}
