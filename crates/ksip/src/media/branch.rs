//! Branch-scoped media control. This is not yet connected to SIP forking.
use super::{Identity, Worker};
use ksip_media::{Action, Begin, BranchSessions, Client, Completion, Config, Error, Job, Request};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::TryRecvError,
    },
};

type Branch = (String, String, String);

/// A separate bounded journal and worker for one listener's branch operations.
/// The caller must fence stale SIP work and arrange cleanup on every terminal path.
pub struct Coordinator {
    sessions: BranchSessions,
    worker: Worker,
    identities: HashMap<Identity, Branch>,
    pending: HashMap<Identity, Arc<AtomicBool>>,
    fenced: HashSet<Branch>,
}

impl Coordinator {
    pub fn new(config: Config) -> Result<Self, Error> {
        Ok(Self {
            sessions: BranchSessions::new(config)?,
            worker: Worker::new(config)?,
            identities: HashMap::new(),
            pending: HashMap::new(),
            fenced: HashSet::new(),
        })
    }

    pub fn begin(&mut self, branch: &str, request: Request) -> Result<Vec<Completion>, Error> {
        let identity = (
            request.id,
            request.revision,
            request.generation,
            request.action,
        );
        let session = (
            request.call_id.clone(),
            request.from_tag.clone(),
            branch.to_owned(),
        );
        if request.action != Action::Delete && self.fenced.contains(&session) {
            return Err(Error::Conflict);
        }
        if self
            .identities
            .get(&identity)
            .is_some_and(|old| old != &session)
        {
            return Err(Error::Conflict);
        }
        let begin = self.sessions.begin(branch, request)?;
        self.identities.insert(identity, session);
        match begin {
            Begin::Dispatch(job) => {
                let cancel = Arc::new(AtomicBool::new(false));
                if identity.3 != Action::Delete {
                    self.pending.insert(identity, Arc::clone(&cancel));
                }
                Ok(self.dispatch(job, cancel))
            }
            Begin::Cached(completion) => {
                self.identities.remove(&identity);
                Ok(vec![completion])
            }
            Begin::Pending | Begin::Deferred => Ok(Vec::new()),
        }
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

    /// Fence an existing branch before scheduling its terminal cleanup.
    /// Queued offer/answer work is cancelled where possible; a job already
    /// executing still finishes and its result is journaled before delete.
    /// The native owner must separately fence its transaction revision and
    /// must not admit another offer using an obsolete branch identity.
    pub fn fence_branch(&mut self, call_id: &str, from_tag: &str, branch: &str) -> bool {
        if !self.sessions.contains(call_id, from_tag, branch) {
            return false;
        }
        let key = (call_id.to_owned(), from_tag.to_owned(), branch.to_owned());
        self.fenced.insert(key.clone());
        for (identity, cancel) in &self.pending {
            if self.identities.get(identity) == Some(&key) {
                cancel.store(true, Ordering::Release);
            }
        }
        true
    }

    fn dispatch(&mut self, job: Job, cancel: Arc<AtomicBool>) -> Vec<Completion> {
        match self.worker.submit(job, cancel) {
            Ok(()) => Vec::new(),
            Err(job) => self.finish(Client::fail_unsent(*job), true),
        }
    }

    fn finish(&mut self, completion: Completion, unsent: bool) -> Vec<Completion> {
        let Some(finished) = self.sessions.finish(completion) else {
            return Vec::new();
        };
        let completion = finished.completion;
        let key = (
            completion.id,
            completion.revision,
            completion.generation,
            completion.action,
        );
        self.pending.remove(&key);
        if let Some((call_id, from_tag, branch)) = self.identities.remove(&key)
            && ((completion.action == Action::Delete && completion.result.is_ok())
                || (completion.action == Action::Offer && unsent))
            && self.sessions.forget(&call_id, &from_tag, &branch)
        {
            self.fenced.remove(&(call_id, from_tag, branch));
        }
        let mut completed = vec![completion];
        if let Some(job) = finished.next {
            completed.extend(self.dispatch(job, Arc::new(AtomicBool::new(false))));
        }
        completed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            endpoint: "172.29.92.12:2223".parse().unwrap(),
            relay_ip: "172.29.92.12".parse().unwrap(),
            port_min: 30000,
            port_max: 30100,
            timeout_ms: 100,
            max_sessions: 2,
        }
    }

    fn offer(id: u64) -> Request {
        Request {
            id, revision: 1, generation: 1,
            call_id: "same-call".into(), from_tag: "caller".into(), to_tag: None,
            action: Action::Offer,
            sdp: b"v=0\r\no=- 1 1 IN IP4 172.29.92.20\r\ns=KSIP\r\nc=IN IP4 172.29.92.20\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n".to_vec(),
            source_ip: "172.29.92.20".parse().unwrap(),
        }
    }

    #[test]
    fn unsent_offer_reclaims_only_its_branch() {
        let mut owner = Coordinator::new(config()).unwrap();
        let Begin::Dispatch(first) = owner.sessions.begin("first", offer(1)).unwrap() else {
            panic!()
        };
        let Begin::Dispatch(_second) = owner.sessions.begin("second", offer(2)).unwrap() else {
            panic!()
        };
        owner.identities.insert(
            (1, 1, 1, Action::Offer),
            ("same-call".into(), "caller".into(), "first".into()),
        );
        let completions = owner.finish(Client::fail_unsent(first), true);
        assert_eq!(completions.len(), 1);
        assert_eq!(owner.sessions.len(), 1);
        assert!(!owner.sessions.forget("same-call", "caller", "second"));
        assert!(matches!(
            owner.sessions.begin("third", offer(3)),
            Ok(Begin::Dispatch(_))
        ));
    }

    #[test]
    fn operation_identity_cannot_alias_another_branch() {
        let mut owner = Coordinator::new(config()).unwrap();
        owner.identities.insert(
            (1, 1, 1, Action::Offer),
            ("same-call".into(), "caller".into(), "first".into()),
        );
        assert!(matches!(
            owner.begin("second", offer(1)),
            Err(Error::Conflict)
        ));
        assert!(owner.sessions.is_empty());
    }

    #[test]
    fn fence_blocks_new_effects_and_cancels_only_the_matching_branch() {
        let mut owner = Coordinator::new(config()).unwrap();
        let Begin::Dispatch(first) = owner.sessions.begin("first", offer(1)).unwrap() else {
            panic!()
        };
        let Begin::Dispatch(_second) = owner.sessions.begin("second", offer(2)).unwrap() else {
            panic!()
        };
        let first_identity = (1, 1, 1, Action::Offer);
        let second_identity = (2, 1, 1, Action::Offer);
        owner.identities.insert(
            first_identity,
            ("same-call".into(), "caller".into(), "first".into()),
        );
        owner.identities.insert(
            second_identity,
            ("same-call".into(), "caller".into(), "second".into()),
        );
        let first_cancel = Arc::new(AtomicBool::new(false));
        let second_cancel = Arc::new(AtomicBool::new(false));
        owner
            .pending
            .insert(first_identity, Arc::clone(&first_cancel));
        owner
            .pending
            .insert(second_identity, Arc::clone(&second_cancel));
        assert!(!owner.fence_branch("other-call", "caller", "first"));
        assert!(owner.fence_branch("same-call", "caller", "first"));
        assert!(first_cancel.load(Ordering::Acquire));
        assert!(!second_cancel.load(Ordering::Acquire));
        assert!(matches!(
            owner.begin("first", offer(1)),
            Err(Error::Conflict)
        ));
        assert!(owner.fence_branch("same-call", "caller", "first"));
        owner.finish(Client::fail_unsent(first), true);
        assert!(!owner.fence_branch("same-call", "caller", "first"));
        assert!(owner.fenced.is_empty());
        assert_eq!(owner.sessions.len(), 1);
    }

    #[test]
    fn deferred_delete_runs_after_stale_offer_and_failed_cleanup_remains_pinned() {
        let mut owner = Coordinator::new(config()).unwrap();
        let Begin::Dispatch(job) = owner.sessions.begin("first", offer(1)).unwrap() else {
            panic!()
        };
        let mut delete = offer(1);
        delete.revision = 2;
        delete.action = Action::Delete;
        delete.sdp.clear();
        let branch = ("same-call".into(), "caller".into(), "first".into());
        owner.identities.insert((1, 1, 1, Action::Offer), branch);
        assert!(owner.fence_branch("same-call", "caller", "first"));
        assert!(owner.begin("first", delete).unwrap().is_empty());
        owner.worker.outstanding = super::super::CAPACITY;
        let completions = owner.finish(Client::fail_unsent(job), true);
        assert_eq!(completions.len(), 2);
        assert_eq!(completions[0].action, Action::Offer);
        assert_eq!(completions[1].action, Action::Delete);
        assert!(completions[1].result.is_err());
        assert_eq!(owner.sessions.len(), 1);
        assert_eq!(owner.fenced.len(), 1);
        assert!(!owner.sessions.forget("same-call", "caller", "first"));
    }
}
