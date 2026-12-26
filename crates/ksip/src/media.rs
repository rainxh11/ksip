//! Bounded RTPengine control worker. All session decisions stay on ingress.
use ksip_media::{Action, Begin, Client, Completion, Config, Error, Job, Request, Sessions};
pub mod branch;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
};

type Identity = (u64, u64, u64, Action);

/// Listener-owned operation journal. Completion is recorded even after SIP
/// cancellation, so any deferred delete follows the in-flight network effect.
pub struct Coordinator {
    sessions: Sessions,
    worker: Worker,
    identities: HashMap<Identity, (String, String)>,
    pending: HashMap<Identity, Arc<AtomicBool>>,
}

impl Coordinator {
    pub fn new(settings: ksip_config::MediaConfig) -> Result<Self, Error> {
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
            worker: Worker::new(config)?,
            identities: HashMap::new(),
            pending: HashMap::new(),
        })
    }

    pub fn begin(&mut self, request: Request) -> Result<Vec<Completion>, Error> {
        let identity = (
            request.id,
            request.revision,
            request.generation,
            request.action,
        );
        let session = (request.call_id.clone(), request.from_tag.clone());
        let begin = self.sessions.begin(request)?;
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
        if let Some((call_id, from_tag)) = self.identities.remove(&key) {
            if completion.action == Action::Delete && completion.result.is_ok() {
                self.sessions.forget_deleted(&call_id, &from_tag);
            } else if completion.action == Action::Offer && unsent {
                self.sessions.forget_unsent(&call_id, &from_tag);
            }
        }
        let mut completed = vec![completion];
        if let Some(job) = finished.next {
            completed.extend(self.dispatch(job, Arc::new(AtomicBool::new(false))));
        }
        completed
    }
}

const CAPACITY: usize = 32;

pub struct Worker {
    sender: Option<SyncSender<(Job, Arc<AtomicBool>)>>,
    receiver: Receiver<(Completion, bool)>,
    thread: Option<JoinHandle<()>>,
    outstanding: usize,
    stopping: Arc<AtomicBool>,
}

impl Worker {
    pub fn new(config: Config) -> Result<Self, ksip_media::Error> {
        let client = Client::new(config)?;
        let (sender, jobs) = mpsc::sync_channel::<(Job, Arc<AtomicBool>)>(CAPACITY);
        let (results, receiver) = mpsc::sync_channel(CAPACITY);
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_stopping = Arc::clone(&stopping);
        let thread = thread::spawn(move || {
            while let Ok((job, cancel)) = jobs.recv() {
                if worker_stopping.load(Ordering::Relaxed) {
                    break;
                }
                let unsent = cancel.load(Ordering::Acquire);
                let completion = if unsent {
                    Client::fail_unsent(job)
                } else {
                    client.execute(job)
                };
                if results.send((completion, unsent)).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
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
                Ok(Some(result))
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
        }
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
