//! Bounded, durable local consumer. It records CDRs; it does not debit accounts.
use super::{Cdr, Id, Limits, Sink, SinkError, effective_uid, safe_file};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Instant,
};

const SNAPSHOT: &str = "cdr-ledger.json";
const STAGING: &str = "cdr-ledger.tmp";
const LOCK: &str = "cdr-ledger.lock";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    version: u8,
    records: Vec<Cdr>,
}

/// One durable accounting entry per event ID, until a separately reconciled
/// operator migration. No automatic deletion or external billing is performed.
pub struct LedgerSink {
    directory: PathBuf,
    _lock: File,
    records: BTreeMap<Id, Cdr>,
    limits: Limits,
    poisoned: bool,
}
fn clear_stage(directory: &Path, uid: u32) -> io::Result<()> {
    let path = directory.join(STAGING);
    match fs::symlink_metadata(&path) {
        Ok(meta)
            if meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.uid() == uid
                && meta.nlink() == 1
                && meta.mode() & 0o077 == 0 =>
        {
            fs::remove_file(path)
        }
        Ok(_) => Err(io::Error::other("invalid ledger staging file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
impl LedgerSink {
    /// Open off the SIP loop. Directory must already exist, be absolute and private.
    /// The producer and consumer should use distinct directories and volumes.
    pub fn open(directory: &Path, limits: Limits) -> io::Result<Self> {
        if !limits.valid() || !directory.is_absolute() {
            return Err(io::Error::other("invalid ledger limits"));
        }
        let meta = fs::symlink_metadata(directory)?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.mode() & 0o077 != 0
            || meta.uid() != effective_uid()?
        {
            return Err(io::Error::other("ledger directory is not private"));
        }
        for producer_file in ["cdr-outbox.json", "cdr-outbox.lock", "cdr-outbox.tmp"] {
            match fs::symlink_metadata(directory.join(producer_file)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(io::Error::other("ledger directory contains producer state")),
            }
        }
        let lock = safe_file(&directory.join(LOCK), meta.uid(), true)?;
        lock.try_lock()
            .map_err(|_| io::Error::other("ledger locked"))?;
        clear_stage(directory, meta.uid())?;
        let mut records = BTreeMap::new();
        match safe_file(&directory.join(SNAPSHOT), meta.uid(), false) {
            Ok(file) => {
                if file.metadata()?.len() > limits.bytes as u64 {
                    return Err(io::Error::other("ledger exceeds limit"));
                }
                let mut bytes = Vec::new();
                file.take(limits.bytes as u64 + 1).read_to_end(&mut bytes)?;
                if bytes.len() > limits.bytes {
                    return Err(io::Error::other("ledger exceeds limit"));
                }
                let snapshot: Snapshot = serde_json::from_slice(&bytes)
                    .map_err(|_| io::Error::other("invalid ledger snapshot"))?;
                if snapshot.schema != "ksip.cdr-ledger"
                    || snapshot.version != 1
                    || snapshot.records.len() > limits.records
                {
                    return Err(io::Error::other("invalid ledger version or capacity"));
                }
                for record in snapshot.records {
                    if !record.valid() || records.insert(record.event_id, record).is_some() {
                        return Err(io::Error::other("invalid ledger record"));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(Self {
            directory: directory.to_owned(),
            _lock: lock,
            records,
            limits,
            poisoned: false,
        })
    }
    /// Offline inspection after taking the same exclusive lock; never returns SIP payloads.
    pub fn records(&self) -> impl Iterator<Item = &Cdr> {
        self.records.values()
    }
    pub(super) fn get(&self, id: Id) -> Option<&Cdr> {
        self.records.get(&id)
    }
    fn accept(&mut self, key: Id, record: &Cdr) -> Result<(), SinkError> {
        if self.poisoned || key != record.event_id || !record.valid() {
            return Err(SinkError);
        }
        if let Some(existing) = self.records.get(&key) {
            return if existing == record {
                Ok(())
            } else {
                Err(SinkError)
            };
        }
        if self.records.len() >= self.limits.records {
            return Err(SinkError);
        }
        let mut next = self.records.clone();
        next.insert(key, record.clone());
        let data = serde_json::to_vec(&Snapshot {
            schema: "ksip.cdr-ledger".into(),
            version: 1,
            records: next.values().cloned().collect(),
        })
        .map_err(|_| SinkError)?;
        if data.len() > self.limits.bytes {
            return Err(SinkError);
        }
        let write = || -> io::Result<()> {
            let meta = fs::symlink_metadata(&self.directory)?;
            if !meta.is_dir() || meta.file_type().is_symlink() || meta.mode() & 0o077 != 0 {
                return Err(io::Error::other("invalid ledger directory"));
            }
            clear_stage(&self.directory, meta.uid())?;
            let path = self.directory.join(STAGING);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)?;
            file.write_all(&data)?;
            file.sync_all()?;
            fs::rename(&path, self.directory.join(SNAPSHOT))?;
            File::open(&self.directory)?.sync_all()?;
            Ok(())
        };
        if write().is_err() {
            self.poisoned = true;
            return Err(SinkError);
        }
        self.records = next;
        Ok(())
    }
}
impl Sink for LedgerSink {
    fn deliver(
        &mut self,
        idempotency_key: Id,
        record: &Cdr,
        deadline: Instant,
    ) -> Result<(), SinkError> {
        if Instant::now() >= deadline {
            return Err(SinkError);
        }
        self.accept(idempotency_key, record)?;
        // A completed fsync after the deadline remains an ambiguous acknowledgment;
        // retrying this same key is safe because the ledger stores it durably.
        if Instant::now() >= deadline {
            return Err(SinkError);
        }
        Ok(())
    }
}
