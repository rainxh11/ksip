//! Staged replica reconciliation. Storage runs outside the packet owner; remote
//! flows are only owner-scoped references and must be rechecked by that owner.
use super::{Applied, Cluster, Contact, Error, Owner, Registration, RegistrationEvent, Scope};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Write},
    num::NonZeroU64,
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    thread,
};
use zeroize::Zeroizing;

const MAX_CHECKPOINT: usize = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 1024;
const MAX_CONTACTS: usize = 8;
const MAX_TEXT_BYTES: usize = 512 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Invalid,
    Busy,
    Storage,
    Stale,
    Cluster(Error),
}
/// Contains registration metadata and deliberately has no Debug implementation.
pub struct Checkpoint {
    owner: Owner,
    watermark: u64,
    records: Vec<Registration>,
}
impl Checkpoint {
    pub fn owner(&self) -> Owner {
        self.owner
    }
    pub fn watermark(&self) -> u64 {
        self.watermark
    }
    pub fn records(&self) -> &[Registration] {
        &self.records
    }
    /// Persisted bytes are host-only and may contain contact identifiers.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let entries = self
            .records
            .iter()
            .map(|r| RawRecord {
                tenant: r.scope.tenant().to_owned(),
                aor: r.scope.aor().to_owned(),
                revision: r.revision,
                contacts: r
                    .contacts
                    .iter()
                    .map(|c| RawContact {
                        uri: c.uri.clone(),
                        flow: c.flow_id.get(),
                        expires: c.expires_at,
                    })
                    .collect(),
            })
            .collect();
        let raw = RawCheckpoint {
            version: 1,
            node: self.owner.node.get(),
            epoch: self.owner.epoch.get(),
            watermark: self.watermark,
            entries,
        };
        let mut output = BoundedWriter(Zeroizing::new(Vec::new()));
        serde_json::to_writer(&mut output, &raw).map_err(|_| Failure::Invalid)?;
        Ok(output.0)
    }
    /// Decoded data is untrusted until the externally authorized owner epoch and
    /// full Cluster::reconcile validation have both succeeded.
    pub fn decode(bytes: &[u8]) -> Result<Self, Failure> {
        if bytes.is_empty() || bytes.len() > MAX_CHECKPOINT {
            return Err(Failure::Invalid);
        }
        let raw: RawCheckpoint = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
        if raw.version != 1 || raw.entries.len() > MAX_RECORDS {
            return Err(Failure::Invalid);
        }
        let owner = Owner {
            node: NonZeroU64::new(raw.node).ok_or(Failure::Invalid)?,
            epoch: NonZeroU64::new(raw.epoch).ok_or(Failure::Invalid)?,
        };
        let mut records = Vec::with_capacity(raw.entries.len());
        for r in raw.entries {
            if r.contacts.len() > MAX_CONTACTS {
                return Err(Failure::Invalid);
            }
            let scope = Scope::new(&r.tenant, &r.aor).map_err(|_| Failure::Invalid)?;
            let mut contacts = Vec::with_capacity(r.contacts.len());
            for c in r.contacts {
                if c.uri.len() > 512 || c.expires == 0 {
                    return Err(Failure::Invalid);
                }
                contacts.push(Contact {
                    uri: c.uri,
                    flow_id: NonZeroU64::new(c.flow).ok_or(Failure::Invalid)?,
                    expires_at: c.expires,
                });
            }
            records.push(Registration {
                scope,
                revision: r.revision,
                contacts,
            });
        }
        Ok(Self {
            owner,
            watermark: raw.watermark,
            records,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheckpoint {
    version: u8,
    node: u64,
    epoch: u64,
    watermark: u64,
    entries: Vec<RawRecord>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    tenant: String,
    aor: String,
    revision: u64,
    contacts: Vec<RawContact>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContact {
    uri: String,
    flow: u64,
    expires: u64,
}
struct BoundedWriter(Zeroizing<Vec<u8>>);
impl Write for BoundedWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self
            .0
            .len()
            .checked_add(input.len())
            .is_none_or(|n| n > MAX_CHECKPOINT)
        {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct Pending {
    ticket: u64,
    owner: Owner,
    candidate: Cluster,
    invalidated: bool,
}
/// One pending checkpoint at a time. A staged owner's reads fail closed until
/// the matching durable acknowledgement; no I/O occurs in these methods.
pub struct Coordinator {
    cluster: Cluster,
    next: u64,
    pending: Option<Pending>,
}
pub struct Work {
    pub ticket: u64,
    pub checkpoint: Checkpoint,
}
pub enum Staged {
    Write(Work),
    Duplicate,
}
impl Coordinator {
    pub fn new(cluster: Cluster) -> Self {
        Self {
            cluster,
            next: 1,
            pending: None,
        }
    }
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }
    pub fn authorize_epoch(&mut self, owner: Owner) -> Result<(), Failure> {
        self.cluster
            .authorize_epoch(owner)
            .map_err(Failure::Cluster)?;
        // Any independently admitted epoch invalidates a staged clone, including
        // changes to a different partition; the clone must never roll it back.
        if let Some(pending) = &mut self.pending {
            pending.invalidated = true;
        }
        Ok(())
    }
    pub fn revoke(&mut self, owner: Owner) -> Result<(), Failure> {
        self.cluster.revoke(owner).map_err(Failure::Cluster)?;
        if let Some(pending) = &mut self.pending {
            pending.invalidated = true;
        }
        Ok(())
    }
    pub fn contacts(
        &mut self,
        owner: Owner,
        scope: &Scope,
        now: u64,
    ) -> Result<Vec<super::RemoteContact>, Error> {
        self.cluster.contacts(owner, scope, now)
    }
    /// Only committed state can prove an explicit empty owner record.
    pub fn offline(
        &mut self,
        owner: Owner,
        scope: &Scope,
        now: u64,
    ) -> Result<Option<(Owner, u64)>, Error> {
        self.cluster.offline(owner, scope, now)
    }
    /// A lost owner check invalidates the whole partition until reconciliation.
    pub fn invalidate_owner(&mut self, owner: Owner) -> Result<(), Failure> {
        let watermark = self
            .cluster
            .node(owner)
            .map_err(Failure::Cluster)?
            .stream
            .watermark;
        self.cluster
            .mark_lost(owner, watermark)
            .map_err(Failure::Cluster)?;
        if let Some(pending) = &mut self.pending {
            pending.invalidated = true;
        }
        Ok(())
    }
    pub fn stage_event(&mut self, event: RegistrationEvent) -> Result<Staged, Failure> {
        if self.pending.is_some() {
            return Err(Failure::Busy);
        }
        let owner = event.owner;
        let through = event.sequence;
        let mut candidate = self.cluster.clone();
        match candidate.apply(event) {
            Ok(Applied::Duplicate) => return Ok(Staged::Duplicate),
            Ok(Applied::Applied) => {}
            Err(error) => {
                if let Ok(node) = candidate.node(owner)
                    && through >= node.stream.watermark
                {
                    let _ = candidate.mark_lost(owner, through);
                }
                self.cluster = candidate;
                return Err(Failure::Cluster(error));
            }
        }
        self.stage(owner, through, candidate)
    }
    fn stage_snapshot(&mut self, checkpoint: Checkpoint) -> Result<Work, Failure> {
        if self.pending.is_some() {
            return Err(Failure::Busy);
        }
        let owner = checkpoint.owner;
        let watermark = checkpoint.watermark;
        let mut candidate = self.cluster.clone();
        if let Err(error) = candidate.reconcile(owner, watermark, checkpoint.records) {
            if let Ok(node) = self.cluster.node(owner)
                && watermark >= node.stream.watermark
            {
                let _ = self.cluster.mark_lost(owner, watermark);
            }
            return Err(Failure::Cluster(error));
        }
        self.stage(owner, watermark, candidate)
            .and_then(|s| match s {
                Staged::Write(work) => Ok(work),
                Staged::Duplicate => Err(Failure::Invalid),
            })
    }
    /// Apply a verified authoritative owner snapshot. Checkpoints loaded from
    /// disk must not be used to restore live flow authority after restart.
    pub fn stage_authoritative(
        &mut self,
        owner: Owner,
        watermark: u64,
        records: Vec<Registration>,
    ) -> Result<Work, Failure> {
        self.stage_snapshot(Checkpoint {
            owner,
            watermark,
            records,
        })
    }
    fn stage(&mut self, owner: Owner, through: u64, candidate: Cluster) -> Result<Staged, Failure> {
        let stream = &candidate.node(owner).map_err(Failure::Cluster)?.stream;
        // Block stale reads as soon as a newer owner state is observed, including
        // when encoding, ticket allocation or durable submission subsequently fails.
        self.cluster
            .mark_lost(owner, through)
            .map_err(Failure::Cluster)?;
        let mut text = 0usize;
        if stream.registrations.len() > MAX_RECORDS {
            return Err(Failure::Invalid);
        }
        for registration in stream.registrations.values() {
            if registration.contacts.len() > MAX_CONTACTS {
                return Err(Failure::Invalid);
            }
            text = text
                .checked_add(registration.scope.tenant().len() + registration.scope.aor().len())
                .ok_or(Failure::Invalid)?;
            for contact in &registration.contacts {
                text = text
                    .checked_add(contact.uri.len())
                    .ok_or(Failure::Invalid)?;
            }
            if text > MAX_TEXT_BYTES {
                return Err(Failure::Invalid);
            }
        }
        let checkpoint = Checkpoint {
            owner,
            watermark: stream.watermark,
            records: stream.registrations.values().cloned().collect(),
        };
        // Reject oversized checkpoint payloads while keeping this owner blocked.
        checkpoint.encode()?;
        let ticket = self.next;
        let next = ticket.checked_add(1).ok_or(Failure::Invalid)?;
        self.next = next;
        self.pending = Some(Pending {
            ticket,
            owner,
            candidate,
            invalidated: false,
        });
        Ok(Staged::Write(Work { ticket, checkpoint }))
    }
    /// Only matching acknowledged storage publishes the staged snapshot. Call
    /// with false only after a definitive terminal worker result or rejected
    /// enqueue. On timeout, leave the ticket pending until its outcome is known;
    /// replacing an in-flight writer could allow an old write to land later.
    pub fn finish(&mut self, ticket: u64, durable: bool) -> Result<(), Failure> {
        let pending = self.pending.as_ref().ok_or(Failure::Stale)?;
        if pending.ticket != ticket {
            return Err(Failure::Stale);
        }
        let mut pending = self.pending.take().ok_or(Failure::Stale)?;
        if !durable {
            return Err(Failure::Storage);
        }
        if pending.invalidated {
            return Err(Failure::Stale);
        }
        pending
            .candidate
            .node(pending.owner)
            .map_err(Failure::Cluster)?;
        pending.candidate.last_wall = pending.candidate.last_wall.max(self.cluster.last_wall);
        pending.candidate.last_mono = pending.candidate.last_mono.max(self.cluster.last_mono);
        self.cluster = pending.candidate;
        Ok(())
    }
}
/// Implementations must atomically persist and sync before returning success.
/// Errors can be ambiguous; callers must not expose pending state on failure.
pub trait Storage: Send + 'static {
    fn commit(&mut self, checkpoint: &Checkpoint) -> Result<(), Failure>;
}
pub struct Completion {
    pub ticket: u64,
    pub result: Result<(), Failure>,
}
/// Fixed-size channel and exactly one outstanding operation. Dropping never
/// blocks the packet owner; a timed-out operation remains an unknown outcome.
pub struct Worker {
    input: SyncSender<Work>,
    output: Receiver<Completion>,
    pending: bool,
}
impl Worker {
    pub fn start(mut storage: impl Storage) -> Result<Self, Failure> {
        let (input, rx) = mpsc::sync_channel::<Work>(1);
        let (tx, output) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("ksip-cluster-storage".into())
            .spawn(move || {
                while let Ok(work) = rx.recv() {
                    let result = storage.commit(&work.checkpoint);
                    let failed = result.is_err();
                    if tx
                        .send(Completion {
                            ticket: work.ticket,
                            result,
                        })
                        .is_err()
                        || failed
                    {
                        break;
                    }
                }
            })
            .map_err(|_| Failure::Storage)?;
        Ok(Self {
            input,
            output,
            pending: false,
        })
    }
    pub fn submit(&mut self, work: Work) -> Result<(), Failure> {
        if self.pending {
            return Err(Failure::Busy);
        }
        match self.input.try_send(work) {
            Ok(()) => {
                self.pending = true;
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(Failure::Busy),
            Err(TrySendError::Disconnected(_)) => Err(Failure::Storage),
        }
    }
    pub fn poll(&mut self) -> Result<Option<Completion>, Failure> {
        match self.output.try_recv() {
            Ok(c) => {
                self.pending = false;
                Ok(Some(c))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(Failure::Storage),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    fn owner(node: u64, epoch: u64) -> Owner {
        Owner {
            node: NonZeroU64::new(node).unwrap(),
            epoch: NonZeroU64::new(epoch).unwrap(),
        }
    }
    fn scope() -> Scope {
        Scope::new("tenant", "sip:alice@lab.invalid").unwrap()
    }
    fn registration(revision: u64) -> Registration {
        Registration {
            scope: scope(),
            revision,
            contacts: vec![Contact {
                uri: "sip:alice@client.invalid;transport=ws".into(),
                flow_id: NonZeroU64::new(12).unwrap(),
                expires_at: 1000,
            }],
        }
    }
    struct TestStore {
        fail: Arc<AtomicBool>,
    }
    impl Storage for TestStore {
        fn commit(&mut self, checkpoint: &Checkpoint) -> Result<(), Failure> {
            if self.fail.load(Ordering::Acquire) {
                return Err(Failure::Storage);
            }
            let bytes = checkpoint.encode()?;
            let decoded = Checkpoint::decode(&bytes)?;
            if decoded.owner() != checkpoint.owner()
                || decoded.watermark() != checkpoint.watermark()
            {
                return Err(Failure::Invalid);
            }
            Ok(())
        }
    }
    fn wait(worker: &mut Worker) -> Completion {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(done) = worker.poll().unwrap() {
                return done;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(1));
        }
    }
    #[test]
    fn offline_requires_durable_explicit_tombstone_and_valid_owner() {
        let a = owner(1, 1);
        let mut cluster = Cluster::new(owner(2, 1), Default::default()).unwrap();
        cluster.authorize_epoch(a).unwrap();
        let mut c = Coordinator::new(cluster);
        assert_eq!(c.offline(a, &scope(), 1), Err(Error::NeedsReconciliation));
        let work = c.stage_authoritative(a, 0, vec![]).unwrap();
        assert_eq!(c.offline(a, &scope(), 2), Err(Error::NeedsReconciliation));
        c.finish(work.ticket, true).unwrap();
        assert_eq!(c.offline(a, &scope(), 3), Ok(None));

        let work = c.stage_authoritative(a, 1, vec![registration(1)]).unwrap();
        c.finish(work.ticket, true).unwrap();
        assert_eq!(c.offline(a, &scope(), 1000), Ok(None)); // expired positive is not a tombstone
        let mut tombstone = registration(2);
        tombstone.contacts.clear();
        let work = c
            .stage_authoritative(a, 2, vec![tombstone.clone()])
            .unwrap();
        assert_eq!(
            c.offline(a, &scope(), 1000),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(c.finish(work.ticket + 1, true), Err(Failure::Stale));
        assert_eq!(
            c.offline(a, &scope(), 1000),
            Err(Error::NeedsReconciliation)
        );
        c.finish(work.ticket, true).unwrap();
        assert_eq!(c.offline(a, &scope(), 1001), Ok(Some((a, 2))));
        assert_eq!(c.offline(a, &scope(), 1000), Err(Error::ClockRegression));
        let missing = Scope::new("tenant", "sip:bob@lab.invalid").unwrap();
        assert_eq!(c.offline(a, &missing, 1001), Ok(None));

        let work = c.stage_authoritative(a, 3, vec![tombstone]).unwrap();
        assert_eq!(c.finish(work.ticket, false), Err(Failure::Storage));
        assert_eq!(
            c.offline(a, &scope(), 1001),
            Err(Error::NeedsReconciliation)
        );
        c.authorize_epoch(owner(1, 2)).unwrap();
        assert_eq!(c.offline(a, &scope(), 1001), Err(Error::StaleEpoch));
        assert_eq!(
            c.offline(owner(1, 2), &scope(), 1001),
            Err(Error::NeedsReconciliation)
        );
    }
    #[test]
    fn publish_requires_durable_ack_duplicate_is_no_write_and_failure_blocks_reads() {
        let a = owner(1, 1);
        let b = owner(2, 1);
        let mut cluster = Cluster::new(b, Default::default()).unwrap();
        cluster.authorize_epoch(a).unwrap();
        let mut c = Coordinator::new(cluster);
        let fail = Arc::new(AtomicBool::new(false));
        let mut worker = Worker::start(TestStore {
            fail: Arc::clone(&fail),
        })
        .unwrap();
        let work = c.stage_authoritative(a, 0, vec![]).unwrap();
        let ticket = work.ticket;
        worker.submit(work).unwrap();
        assert_eq!(c.contacts(a, &scope(), 1), Err(Error::NeedsReconciliation));
        assert_eq!(c.finish(ticket + 1, true), Err(Failure::Stale));
        let done = wait(&mut worker);
        c.finish(done.ticket, done.result.is_ok()).unwrap();
        let event = RegistrationEvent {
            owner: a,
            sequence: 1,
            registration: registration(1),
        };
        let work = match c.stage_event(event.clone()).unwrap() {
            Staged::Write(work) => work,
            _ => panic!("expected checkpoint"),
        };
        assert_eq!(c.contacts(a, &scope(), 2), Err(Error::NeedsReconciliation));
        worker.submit(work).unwrap();
        let done = wait(&mut worker);
        c.finish(done.ticket, done.result.is_ok()).unwrap();
        assert_eq!(c.contacts(a, &scope(), 2).unwrap().len(), 1);
        assert!(matches!(c.stage_event(event), Ok(Staged::Duplicate)));
        let event = RegistrationEvent {
            owner: a,
            sequence: 2,
            registration: registration(2),
        };
        let work = match c.stage_event(event).unwrap() {
            Staged::Write(work) => work,
            _ => panic!("expected checkpoint"),
        };
        fail.store(true, Ordering::Release);
        worker.submit(work).unwrap();
        let done = wait(&mut worker);
        assert_eq!(done.result, Err(Failure::Storage));
        assert_eq!(c.finish(done.ticket, false), Err(Failure::Storage));
        assert_eq!(c.contacts(a, &scope(), 3), Err(Error::NeedsReconciliation));
        let mut worker = Worker::start(TestStore {
            fail: Arc::new(AtomicBool::new(false)),
        })
        .unwrap();
        let work = c.stage_authoritative(a, 2, vec![registration(2)]).unwrap();
        worker.submit(work).unwrap();
        let done = wait(&mut worker);
        c.finish(done.ticket, done.result.is_ok()).unwrap();
        assert_eq!(c.contacts(a, &scope(), 3).unwrap()[0].revision, 2);
        c.authorize_epoch(owner(1, 2)).unwrap();
        assert_eq!(c.contacts(a, &scope(), 3), Err(Error::StaleEpoch));
    }
    #[test]
    fn checkpoints_are_bounded_versioned_and_never_implicit_authority() {
        let data = Checkpoint {
            owner: owner(1, 1),
            watermark: 1,
            records: vec![registration(1)],
        }
        .encode()
        .unwrap();
        let checkpoint = Checkpoint::decode(&data).unwrap();
        assert_eq!(checkpoint.owner(), owner(1, 1));
        assert_eq!(checkpoint.records().len(), 1);
        assert!(
            Checkpoint::decode(br#"{"version":2,"node":1,"epoch":1,"watermark":0,"entries":[]}"#)
                .is_err()
        );
        assert!(Checkpoint::decode(&vec![b'x'; MAX_CHECKPOINT + 1]).is_err());
        let mut cluster = Cluster::new(owner(2, 1), Default::default()).unwrap();
        cluster.authorize_epoch(owner(1, 1)).unwrap();
        let mut recovered = Coordinator::new(cluster);
        assert_eq!(
            recovered.contacts(owner(1, 1), &scope(), 1),
            Err(Error::NeedsReconciliation)
        );
    }
    #[test]
    fn conflicting_snapshot_blocks_reads_and_unresolved_write_blocks_replacement() {
        struct Held(std::sync::mpsc::Receiver<()>);
        impl Storage for Held {
            fn commit(&mut self, _: &Checkpoint) -> Result<(), Failure> {
                self.0.recv().map_err(|_| Failure::Storage)
            }
        }
        let a = owner(1, 1);
        let mut cluster = Cluster::new(owner(2, 1), Default::default()).unwrap();
        cluster.authorize_epoch(a).unwrap();
        cluster.reconcile(a, 1, vec![registration(1)]).unwrap();
        let mut coordinator = Coordinator::new(cluster);
        assert!(coordinator.stage_authoritative(a, 1, vec![]).is_err());
        assert_eq!(
            coordinator.contacts(a, &scope(), 1),
            Err(Error::NeedsReconciliation)
        );
        let work = coordinator
            .stage_authoritative(a, 1, vec![registration(1)])
            .unwrap();
        let (release, receiver) = std::sync::mpsc::channel();
        let mut worker = Worker::start(Held(receiver)).unwrap();
        worker.submit(work).unwrap();
        assert!(coordinator.has_pending());
        assert!(matches!(
            coordinator.stage_authoritative(a, 1, vec![registration(1)]),
            Err(Failure::Busy)
        ));
        assert!(worker.poll().unwrap().is_none());
        assert_eq!(
            coordinator.contacts(a, &scope(), 1),
            Err(Error::NeedsReconciliation)
        );
        release.send(()).unwrap();
        let done = wait(&mut worker);
        coordinator
            .finish(done.ticket, done.result.is_ok())
            .unwrap();
        assert_eq!(coordinator.contacts(a, &scope(), 1).unwrap().len(), 1);
    }
    #[test]
    fn owner_loss_or_epoch_change_during_storage_cannot_republish_stale_clone() {
        let a = owner(1, 1);
        let b = owner(3, 1);
        let b_scope = Scope::new("tenant", "sip:bob@lab.invalid").unwrap();
        let mut b_registration = registration(1);
        b_registration.scope = b_scope.clone();
        b_registration.contacts[0].expires_at = 10;
        let mut cluster = Cluster::new(owner(2, 1), Default::default()).unwrap();
        cluster.authorize_epoch(a).unwrap();
        cluster.authorize_epoch(b).unwrap();
        cluster.reconcile(a, 1, vec![registration(1)]).unwrap();
        cluster.reconcile(b, 1, vec![b_registration]).unwrap();
        let mut coordinator = Coordinator::new(cluster);
        let event = RegistrationEvent {
            owner: a,
            sequence: 2,
            registration: registration(2),
        };
        let work = match coordinator.stage_event(event.clone()).unwrap() {
            Staged::Write(w) => w,
            _ => panic!("expected write"),
        };
        coordinator.invalidate_owner(a).unwrap();
        assert_eq!(coordinator.finish(work.ticket, true), Err(Failure::Stale));
        assert_eq!(
            coordinator.contacts(a, &scope(), 2),
            Err(Error::NeedsReconciliation)
        );
        let work = coordinator
            .stage_authoritative(a, 2, vec![registration(2)])
            .unwrap();
        coordinator.finish(work.ticket, true).unwrap();
        let event = RegistrationEvent {
            owner: a,
            sequence: 3,
            registration: registration(3),
        };
        let work = match coordinator.stage_event(event.clone()).unwrap() {
            Staged::Write(w) => w,
            _ => panic!("expected write"),
        };
        coordinator.invalidate_owner(b).unwrap();
        assert_eq!(coordinator.finish(work.ticket, true), Err(Failure::Stale));
        assert_eq!(
            coordinator.contacts(b, &b_scope, 3),
            Err(Error::NeedsReconciliation)
        );
        assert_eq!(
            coordinator.contacts(a, &scope(), 3),
            Err(Error::NeedsReconciliation)
        );
        let work = coordinator
            .stage_authoritative(a, 3, vec![registration(3)])
            .unwrap();
        coordinator.authorize_epoch(owner(3, 2)).unwrap();
        assert_eq!(coordinator.finish(work.ticket, true), Err(Failure::Stale));
        assert_eq!(coordinator.contacts(b, &b_scope, 4), Err(Error::StaleEpoch));
        assert_eq!(
            coordinator.contacts(owner(3, 2), &b_scope, 4),
            Err(Error::NeedsReconciliation)
        );
        let work = coordinator
            .stage_authoritative(a, 3, vec![registration(3)])
            .unwrap();
        coordinator.revoke(a).unwrap();
        assert_eq!(coordinator.finish(work.ticket, true), Err(Failure::Stale));
        assert_eq!(coordinator.contacts(a, &scope(), 5), Err(Error::StaleEpoch));
    }
    #[test]
    fn elapsed_wall_time_during_storage_cannot_resurrect_expired_other_partition() {
        let a = owner(1, 1);
        let b = owner(3, 1);
        let b_scope = Scope::new("tenant", "sip:bob@lab.invalid").unwrap();
        let mut b_registration = registration(1);
        b_registration.scope = b_scope.clone();
        b_registration.contacts[0].expires_at = 10;
        let mut cluster = Cluster::new(owner(2, 1), Default::default()).unwrap();
        cluster.authorize_epoch(a).unwrap();
        cluster.authorize_epoch(b).unwrap();
        cluster.reconcile(a, 1, vec![registration(1)]).unwrap();
        cluster.reconcile(b, 1, vec![b_registration]).unwrap();
        let mut coordinator = Coordinator::new(cluster);
        let work = match coordinator
            .stage_event(RegistrationEvent {
                owner: a,
                sequence: 2,
                registration: registration(2),
            })
            .unwrap()
        {
            Staged::Write(w) => w,
            _ => panic!("expected write"),
        };
        assert!(coordinator.contacts(b, &b_scope, 10).unwrap().is_empty());
        coordinator.finish(work.ticket, true).unwrap();
        assert_eq!(
            coordinator.contacts(b, &b_scope, 9),
            Err(Error::ClockRegression)
        );
        assert!(coordinator.contacts(b, &b_scope, 10).unwrap().is_empty());
    }
}
