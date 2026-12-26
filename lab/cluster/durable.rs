//! Synthetic two-process durable reconciliation adapter. This is lab code, not a
//! production cluster transport or fencing authority.
use super::*;
use ksip::cluster::reconcile::{Checkpoint, Coordinator, Failure, Staged, Storage, Work, Worker};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::atomic::AtomicUsize,
};

pub struct Durable {
    coordinator: Coordinator,
    worker: Worker,
    directory: PathBuf,
    fail: Arc<AtomicBool>,
    writes: Arc<AtomicUsize>,
}
struct Disk {
    directory: PathBuf,
    fail: Arc<AtomicBool>,
    writes: Arc<AtomicUsize>,
}
impl Storage for Disk {
    fn commit(&mut self, checkpoint: &Checkpoint) -> Result<(), Failure> {
        if self.fail.load(Ordering::Acquire) {
            return Err(Failure::Storage);
        }
        let mut bytes = checkpoint.encode()?;
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &LAB_KEYS[0]), &bytes);
        bytes.extend_from_slice(tag.as_ref());
        let stage = self.directory.join("replica.next");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&stage)
            .map_err(|_| Failure::Storage)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| Failure::Storage)?;
        fs::rename(stage, self.directory.join("replica.snapshot")).map_err(|_| Failure::Storage)?;
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Failure::Storage)?;
        self.writes.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}
fn read_checkpoint(path: &Path) -> Result<Option<Checkpoint>, Failure> {
    let file = match File::open(path.join("replica.snapshot")) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Failure::Storage),
    };
    let mut bytes = Vec::new();
    file.take((4 * 1024 * 1024 + 33) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Storage)?;
    if bytes.len() < 33 || bytes.len() > 4 * 1024 * 1024 + 32 {
        return Err(Failure::Invalid);
    }
    let (data, tag) = bytes.split_at(bytes.len() - 32);
    hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, &LAB_KEYS[0]), data, tag)
        .map_err(|_| Failure::Invalid)?;
    Checkpoint::decode(data).map(Some)
}
impl Durable {
    pub fn new(
        local_epoch: u64,
        remote_epoch: u64,
        directory: PathBuf,
    ) -> Result<(Self, &'static str), Failure> {
        if !directory.is_absolute() || !directory.is_dir() || remote_epoch == 0 {
            return Err(Failure::Invalid);
        }
        let loaded = read_checkpoint(&directory)?;
        let state = match loaded.as_ref() {
            None => "DURABLE_EMPTY",
            Some(c) if c.owner() == owner(1, remote_epoch) => "DURABLE_LOADED_UNTRUSTED",
            Some(_) => "DURABLE_STALE",
        };
        let mut cluster =
            Cluster::new(owner(2, local_epoch), Limits::default()).map_err(Failure::Cluster)?;
        cluster
            .authorize_epoch(owner(1, remote_epoch))
            .map_err(Failure::Cluster)?;
        let fail = Arc::new(AtomicBool::new(false));
        let writes = Arc::new(AtomicUsize::new(0));
        let worker = Worker::start(Disk {
            directory: directory.clone(),
            fail: Arc::clone(&fail),
            writes: Arc::clone(&writes),
        })?;
        Ok((
            Self {
                coordinator: Coordinator::new(cluster),
                worker,
                directory,
                fail,
                writes,
            },
            state,
        ))
    }
    pub fn fail_next(&self) {
        self.fail.store(true, Ordering::Release);
    }
    pub fn reopen(&mut self) -> Result<(), Failure> {
        if self.coordinator.has_pending() {
            return Err(Failure::Busy);
        }
        self.fail.store(false, Ordering::Release);
        self.worker = Worker::start(Disk {
            directory: self.directory.clone(),
            fail: Arc::clone(&self.fail),
            writes: Arc::clone(&self.writes),
        })?;
        Ok(())
    }
    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::Acquire)
    }
    pub fn fence(&mut self, epoch: u64) -> String {
        if epoch == 0 {
            return "INVALID".into();
        }
        match self.coordinator.authorize_epoch(owner(1, epoch)) {
            Ok(()) => "FENCED".into(),
            Err(e) => format!("FENCE_{e:?}"),
        }
    }
    pub fn lookup(&mut self, epoch: u64) -> String {
        if epoch == 0 {
            return "INVALID".into();
        }
        match self.coordinator.contacts(owner(1, epoch), &scope(), 1000) {
            Ok(v) if v.is_empty() => "EMPTY".into(),
            Ok(v) => format!(
                "CONTACT {} {} {}",
                v[0].owner.node, v[0].revision, v[0].contact.flow_id
            ),
            Err(e) => format!("LOOKUP_{e:?}"),
        }
    }
    pub fn contact(&mut self, epoch: u64) -> Option<ksip::cluster::RemoteContact> {
        if epoch == 0 {
            return None;
        }
        self.coordinator
            .contacts(owner(1, epoch), &scope(), 1000)
            .ok()?
            .into_iter()
            .next()
    }
    pub fn owner_unreachable(&mut self, epoch: u64) {
        if epoch > 0 {
            let _ = self.coordinator.invalidate_owner(owner(1, epoch));
        }
    }
    fn persist(&mut self, work: Work, success: &str) -> String {
        let ticket = work.ticket;
        if self.worker.submit(work).is_err() {
            let _ = self.coordinator.finish(ticket, false);
            return "STORAGE_FAILED".into();
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match self.worker.poll() {
                Ok(Some(done)) => {
                    if done.ticket != ticket {
                        return "STORAGE_UNKNOWN".into();
                    }
                    return match self.coordinator.finish(done.ticket, done.result.is_ok()) {
                        Ok(()) => success.into(),
                        Err(_) => "STORAGE_FAILED".into(),
                    };
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(1)),
                _ => {
                    return "STORAGE_UNKNOWN".into();
                }
            }
        }
    }
    pub fn receive(&mut self, frame: Vec<u8>) -> String {
        let (sender, payload) = match open(&frame) {
            Ok(v) => v,
            Err(e) => return e.into(),
        };
        if sender != 1 {
            return "FOREIGN".into();
        }
        match payload {
            Payload::Snapshot {
                epoch,
                watermark,
                revision,
                flow,
            } if epoch > 0 => {
                let records = match (revision, flow) {
                    (None, None) => vec![],
                    (Some(r), Some(f)) if r > 0 && f > 0 => vec![registration(r, f)],
                    (Some(r), None) if r > 0 => vec![tombstone(r)],
                    _ => return "INVALID".into(),
                };
                match self
                    .coordinator
                    .stage_authoritative(owner(1, epoch), watermark, records)
                {
                    Ok(work) => self.persist(work, "SNAPSHOT_OK"),
                    Err(Failure::Cluster(e)) => format!("SNAPSHOT_{e:?}"),
                    Err(_) => "STORAGE_FAILED".into(),
                }
            }
            Payload::Event {
                epoch,
                sequence,
                revision,
                flow,
            } if epoch > 0 && revision > 0 && flow != Some(0) => {
                let event = RegistrationEvent {
                    owner: owner(1, epoch),
                    sequence,
                    registration: flow
                        .map_or_else(|| tombstone(revision), |f| registration(revision, f)),
                };
                match self.coordinator.stage_event(event) {
                    Ok(Staged::Write(work)) => self.persist(work, "EVENT_APPLIED"),
                    Ok(Staged::Duplicate) => "EVENT_DUPLICATE".into(),
                    Err(Failure::Cluster(e)) => format!("EVENT_{e:?}"),
                    Err(_) => "STORAGE_FAILED".into(),
                }
            }
            _ => "INVALID".into(),
        }
    }
}
