//! Caller-driven nonblocking delivery and retention scheduling.
use super::{
    Cdr, Completion, Failure, Limits, MAX_DELIVERY, MAX_UTC_MICROS, Outbox, Storage, SubmitError,
    consumer::LedgerSink,
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

const INTERNAL: u64 = 1 << 63;
const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// All durations are host policy. UTC is used only for retention and record timestamps.
#[derive(Clone, Copy)]
pub struct Settings {
    pub retry_interval: Duration,
    pub delivery_timeout: Duration,
    pub prune_interval: Duration,
    pub acknowledged_retention_us: u64,
    pub batch: usize,
}
impl Settings {
    fn valid(self) -> bool {
        self.retry_interval >= Duration::from_millis(10)
            && self.retry_interval <= MAX_INTERVAL
            && !self.delivery_timeout.is_zero()
            && self.delivery_timeout <= MAX_DELIVERY_TIMEOUT
            && self.prune_interval >= Duration::from_millis(10)
            && self.prune_interval <= MAX_INTERVAL
            && self.acknowledged_retention_us > 0
            && self.acknowledged_retention_us <= MAX_UTC_MICROS
            && (1..=MAX_DELIVERY).contains(&self.batch)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Busy,
    Unavailable,
    Halted,
}
/// Counts recovered before any new work; records may overlap across the stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub producer_records: usize,
    pub producer_pending: usize,
    pub consumer_records: usize,
}
impl From<SubmitError> for Error {
    fn from(value: SubmitError) -> Self {
        match value {
            SubmitError::Invalid => Self::Invalid,
            SubmitError::Busy => Self::Busy,
            SubmitError::Unavailable => Self::Unavailable,
        }
    }
}
#[derive(Clone, Copy)]
enum Background {
    Delivery(u64),
    Prune(u64),
}
/// The owner must call `poll` until empty and `tick` regularly outside SIP locks.
/// Opening and dropping this object can block on disk/worker shutdown; do those
/// operations outside the SIP event loop. `try_enqueue`, `poll` and `tick` do no I/O.
pub struct Driver {
    outbox: Outbox,
    settings: Settings,
    next_delivery: Instant,
    next_prune: Instant,
    next_operation: u64,
    background: Option<Background>,
    last_utc_us: u64,
    halted: bool,
}
impl Driver {
    /// Open distinct private producer and consumer directories during startup.
    pub fn open_local(
        producer: &Path,
        consumer: &Path,
        producer_limits: Limits,
        consumer_limits: Limits,
        settings: Settings,
    ) -> io::Result<Self> {
        Self::open_local_with_recovery(
            producer,
            consumer,
            producer_limits,
            consumer_limits,
            settings,
        )
        .map(|(driver, _)| driver)
    }
    /// Open locally and report bounded startup counts for conservative admission budgets.
    pub fn open_local_with_recovery(
        producer: &Path,
        consumer: &Path,
        producer_limits: Limits,
        consumer_limits: Limits,
        settings: Settings,
    ) -> io::Result<(Self, Recovery)> {
        if !settings.valid() {
            return Err(io::Error::other("invalid CDR driver settings"));
        }
        let p = fs::symlink_metadata(producer)?;
        let c = fs::symlink_metadata(consumer)?;
        if !p.is_dir()
            || !c.is_dir()
            || p.file_type().is_symlink()
            || c.file_type().is_symlink()
            || (p.dev(), p.ino()) == (c.dev(), c.ino())
        {
            return Err(io::Error::other(
                "CDR stores must be distinct private directories",
            ));
        }
        let sink = LedgerSink::open(consumer, consumer_limits)?;
        let consumer_records = sink.records().count();
        let storage = Storage::open(producer, producer_limits)?;
        for entry in storage.records.values() {
            match sink.get(entry.record.event_id) {
                Some(record) if record != &entry.record => {
                    return Err(io::Error::other("CDR store conflict"));
                }
                None if entry.acknowledged_at_us.is_some() => {
                    return Err(io::Error::other("acknowledged CDR missing from ledger"));
                }
                _ => {}
            }
        }
        let outbox = Outbox::start(storage, sink)?;
        let producer_records = outbox.recovered_records();
        let producer_pending = outbox.recovered_pending();
        let driver = Self::new(outbox, settings)
            .map_err(|_| io::Error::other("invalid CDR driver settings"))?;
        Ok((
            driver,
            Recovery {
                producer_records,
                producer_pending,
                consumer_records,
            },
        ))
    }
    /// A custom host-only sink must provide the same durable idempotency contract.
    pub fn new(outbox: Outbox, settings: Settings) -> Result<Self, Error> {
        if !settings.valid() {
            return Err(Error::Invalid);
        }
        let now = Instant::now();
        Ok(Self {
            outbox,
            settings,
            next_delivery: now,
            next_prune: now,
            next_operation: 1,
            background: None,
            last_utc_us: 0,
            halted: false,
        })
    }
    /// Host operation IDs are in 1..2^63; only completion Stored means durable.
    pub fn try_enqueue(&mut self, operation: u64, record: Cdr) -> Result<(), Error> {
        if self.halted {
            return Err(Error::Halted);
        }
        if operation == 0 || operation >= INTERNAL {
            return Err(Error::Invalid);
        }
        self.outbox
            .try_enqueue(operation, record)
            .map_err(Into::into)
    }
    /// Return every completion, including automatic operations (IDs >= 2^63).
    /// A storage-unknown outcome halts new work until explicit recovery/reopen.
    pub fn poll(&mut self) -> Option<Completion> {
        let event = self.outbox.try_recv()?;
        let operation = event.operation();
        let now = Instant::now();
        if matches!(
            &event,
            Completion::Failed {
                error: Failure::StorageUnknown,
                ..
            }
        ) {
            self.halted = true;
        }
        match self.background {
            Some(Background::Delivery(id)) if id == operation => {
                self.background = None;
                self.next_delivery = now.checked_add(self.settings.retry_interval).unwrap_or(now);
                if matches!(&event, Completion::Failed { .. }) {
                    self.halted = true;
                }
            }
            Some(Background::Prune(id)) if id == operation => {
                self.background = None;
                self.next_prune = now.checked_add(self.settings.prune_interval).unwrap_or(now);
                if matches!(&event, Completion::Failed { .. }) {
                    self.halted = true;
                }
            }
            _ => {}
        }
        Some(event)
    }
    /// Schedule at most one delivery or prune without waiting for disk or a sink.
    pub fn tick(&mut self, now_us: u64) -> Result<(), Error> {
        if self.halted {
            return Err(Error::Halted);
        }
        if now_us == 0 || now_us > MAX_UTC_MICROS || now_us < self.last_utc_us {
            return Err(Error::Invalid);
        }
        self.last_utc_us = now_us;
        if self.background.is_some() {
            return Ok(());
        }
        let now = Instant::now();
        if now < self.next_delivery && now < self.next_prune {
            return Ok(());
        }
        if self.next_operation >= INTERNAL {
            self.halted = true;
            return Err(Error::Halted);
        }
        let operation = INTERNAL | self.next_operation;
        // Choose the oldest due task so frequent delivery ticks cannot starve
        // acknowledged-record retention.
        if now >= self.next_delivery
            && (now < self.next_prune || self.next_delivery <= self.next_prune)
        {
            let deadline = now
                .checked_add(self.settings.delivery_timeout)
                .ok_or(Error::Invalid)?;
            self.outbox
                .try_deliver(operation, now_us, self.settings.batch, deadline)?;
            self.background = Some(Background::Delivery(operation));
        } else if let Some(cutoff) = now_us
            .checked_sub(self.settings.acknowledged_retention_us)
            .filter(|v| *v > 0)
        {
            self.outbox.try_prune(operation, cutoff)?;
            self.background = Some(Background::Prune(operation));
        } else {
            self.next_prune = now
                .checked_add(self.settings.prune_interval)
                .ok_or(Error::Invalid)?;
            return Ok(());
        }
        self.next_operation += 1;
        Ok(())
    }
    pub fn is_halted(&self) -> bool {
        self.halted
    }
    /// Whether no background command remains in flight; this performs no I/O.
    pub(crate) fn is_idle(&self) -> bool {
        self.background.is_none() && !self.halted
    }
}
