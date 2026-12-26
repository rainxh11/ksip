//! Host-only accounting coordinator for one native UDP proxy engine.
mod run_state;
use crate::outbox::{
    Cdr, Completion, Enqueue, Id, Kind, Limits,
    driver::{Driver, Error as DriverError, Recovery, Settings},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};

/// This narrow profile is explicitly synthetic and single-tenant.
pub const SYNTHETIC_TENANT: Id = Id([0x51; 16]);
const INTERNAL: u64 = 1 << 63;
const MAX_TRACKED: usize = 4096;
const MAX_INFLIGHT_COMMANDS: usize = 14;
// Includes the producer entry wrapper and maximum-size acknowledgment timestamp.
const RECORD_BYTES: usize = 1024;
const SNAPSHOT_OVERHEAD: usize = 256;
const MAX_UTC_MICROS: u64 = 253_402_300_799_999_999;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    Confirmed,
    Ended,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeEvent {
    pub dialog: u64,
    pub transaction: u64,
    pub generation: u64,
    pub revision: u64,
    pub at_ms: u64,
    pub confirmed_at_ms: u64,
    pub transition: Transition,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Starting,
    Ready,
    Degraded,
    Capacity,
    Gap,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observe {
    Submitted,
    Duplicate,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Unavailable,
    Gap,
}
#[derive(Default, Clone, Copy)]
pub struct Counters {
    pub submitted: u64,
    pub stored: u64,
    pub acknowledged: u64,
    pub pruned: u64,
    pub failures: u64,
}
#[derive(Clone, Copy)]
struct Active {
    confirmed_at_ms: u64,
    transaction: u64,
    generation: u64,
}

/// Open and drop off the SIP loop. The owner serializes methods with its engine.
pub struct Accounting {
    driver: Driver,
    run_state: Option<run_state::RunState>,
    nonce: [u8; 16],
    origin_utc_us: u64,
    producer_slots: usize,
    consumer_slots: usize,
    producer_used: usize,
    consumer_used: usize,
    reserved: usize,
    transactions: BTreeMap<u64, u8>,
    dialogs: BTreeMap<u64, Active>,
    outstanding: BTreeSet<u64>,
    next_operation: u64,
    revision: u64,
    last_event: Option<NativeEvent>,
    starting: bool,
    delivery_fault: bool,
    gap: bool,
    pub counters: Counters,
}
fn slots(limits: Limits) -> usize {
    limits
        .records
        .min(limits.bytes.saturating_sub(SNAPSHOT_OVERHEAD) / RECORD_BYTES)
}
fn derive(nonce: &[u8; 16], dialog: u64, domain: u8) -> Option<Id> {
    let mut input = [0u8; 25];
    input[..16].copy_from_slice(nonce);
    input[16..24].copy_from_slice(&dialog.to_be_bytes());
    input[24] = domain;
    let hash = digest::digest(&digest::SHA256, &input);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash.as_ref()[..16]);
    (bytes != [0; 16]).then_some(Id(bytes))
}
impl Accounting {
    /// One instance must be paired with exactly one newly-created engine and its
    /// monotonic clock origin. A restart creates a fresh engine nonce.
    pub fn open(
        producer: &Path,
        consumer: &Path,
        producer_limits: Limits,
        consumer_limits: Limits,
        settings: Settings,
        origin_utc_us: u64,
    ) -> io::Result<Self> {
        let mut nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("CDR random source unavailable"))?;
        if nonce == [0; 16] {
            return Err(io::Error::other("invalid CDR random source"));
        }
        // Any pre-existing store artifact without a marker belongs to a legacy
        // run, even if an operator previously removed its lock file.
        let mut previously_initialized = false;
        for path in [
            producer.join("cdr-outbox.lock"),
            producer.join("cdr-outbox.json"),
            producer.join("cdr-outbox.tmp"),
            consumer.join("cdr-ledger.lock"),
            consumer.join("cdr-ledger.json"),
            consumer.join("cdr-ledger.tmp"),
        ] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => previously_initialized = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let (driver, recovered) = Driver::open_local_with_recovery(
            producer,
            consumer,
            producer_limits,
            consumer_limits,
            settings,
        )?;
        let run_state = run_state::RunState::begin(producer, previously_initialized)?;
        let mut accounting = Self::new(
            driver,
            recovered,
            producer_limits,
            consumer_limits,
            origin_utc_us,
            nonce,
        )
        .map_err(|_| io::Error::other("invalid CDR accounting limits"))?;
        accounting.run_state = Some(run_state);
        Ok(accounting)
    }
    fn new(
        driver: Driver,
        recovered: Recovery,
        producer_limits: Limits,
        consumer_limits: Limits,
        origin_utc_us: u64,
        nonce: [u8; 16],
    ) -> Result<Self, Error> {
        let producer_slots = slots(producer_limits);
        let consumer_slots = slots(consumer_limits);
        let consumer_used = recovered
            .consumer_records
            .checked_add(recovered.producer_pending)
            .ok_or(Error::Invalid)?;
        if origin_utc_us == 0
            || origin_utc_us > MAX_UTC_MICROS
            || producer_slots < 2
            || consumer_slots < 2
            || nonce == [0; 16]
        {
            return Err(Error::Capacity);
        }
        Ok(Self {
            driver,
            run_state: None,
            nonce,
            origin_utc_us,
            producer_slots,
            consumer_slots,
            producer_used: recovered.producer_records,
            consumer_used,
            reserved: 0,
            transactions: BTreeMap::new(),
            dialogs: BTreeMap::new(),
            outstanding: BTreeSet::new(),
            next_operation: 1,
            revision: 0,
            last_event: None,
            starting: true,
            delivery_fault: false,
            gap: false,
            counters: Counters::default(),
        })
    }
    fn room(&self, additional: usize) -> bool {
        self.producer_used
            .checked_add(self.reserved)
            .and_then(|v| v.checked_add(additional))
            .is_some_and(|v| v <= self.producer_slots)
            && self
                .consumer_used
                .checked_add(self.reserved)
                .and_then(|v| v.checked_add(additional))
                .is_some_and(|v| v <= self.consumer_slots)
    }
    /// Reserve two durable record credits before the first route decision. The
    /// engine transaction must already be established so rejection can be cached.
    pub fn reserve_transaction(&mut self, transaction: u64) -> Result<(), Error> {
        if self.health() != Health::Ready {
            return Err(Error::Unavailable);
        }
        if transaction == 0 || self.transactions.contains_key(&transaction) {
            self.gap = true;
            return Err(Error::Invalid);
        }
        if self.transactions.len() >= MAX_TRACKED || !self.room(2) {
            return Err(Error::Capacity);
        }
        self.transactions.insert(transaction, 2);
        self.reserved += 2;
        Ok(())
    }
    /// Drain native lifecycle events in sequence before reaping transaction credits.
    pub fn observe(&mut self, event: NativeEvent, now_ms: u64) -> Result<Observe, Error> {
        let result = self.observe_inner(event, now_ms);
        if result.is_err() {
            self.gap = true;
        }
        result
    }
    fn observe_inner(&mut self, event: NativeEvent, now_ms: u64) -> Result<Observe, Error> {
        if event.dialog == 0
            || event.transaction == 0
            || event.generation == 0
            || event.revision == 0
            || event.at_ms > now_ms
            || event.confirmed_at_ms > event.at_ms
        {
            self.gap = true;
            return Err(Error::Invalid);
        }
        if self.last_event == Some(event) {
            return Ok(Observe::Duplicate);
        }
        if event.revision <= self.revision {
            self.gap = true;
            return Err(Error::Gap);
        }
        if event.revision != self.revision.saturating_add(1) {
            self.gap = true;
        }
        self.revision = event.revision;
        self.last_event = Some(event);
        let call_id = derive(&self.nonce, event.dialog, 0).ok_or(Error::Gap)?;
        let (kind, domain, duration_us) = match event.transition {
            Transition::Confirmed => {
                if event.at_ms != event.confirmed_at_ms
                    || self.dialogs.contains_key(&event.dialog)
                    || self.dialogs.len() >= MAX_TRACKED
                {
                    self.gap = true;
                    return Err(Error::Gap);
                }
                if self
                    .transactions
                    .get(&event.transaction)
                    .copied()
                    .unwrap_or(0)
                    >= 2
                {
                    *self
                        .transactions
                        .get_mut(&event.transaction)
                        .ok_or(Error::Gap)? -= 2;
                } else {
                    // Extra forked dialog or a missing native reservation is never silently ignored.
                    if !self.transactions.contains_key(&event.transaction) {
                        self.gap = true;
                    }
                    if !self.room(2) {
                        self.gap = true;
                        return Err(Error::Capacity);
                    }
                    self.reserved += 2;
                }
                self.dialogs.insert(
                    event.dialog,
                    Active {
                        confirmed_at_ms: event.confirmed_at_ms,
                        transaction: event.transaction,
                        generation: event.generation,
                    },
                );
                self.reserved = self.reserved.checked_sub(1).ok_or(Error::Gap)?;
                (Kind::DialogConfirmed, 1, None)
            }
            Transition::Ended => {
                let Some(active) = self.dialogs.remove(&event.dialog) else {
                    self.gap = true;
                    return Err(Error::Gap);
                };
                if active.confirmed_at_ms != event.confirmed_at_ms
                    || active.transaction != event.transaction
                    || active.generation != event.generation
                {
                    self.gap = true;
                    return Err(Error::Gap);
                }
                self.reserved = self.reserved.checked_sub(1).ok_or(Error::Gap)?;
                let duration = event
                    .at_ms
                    .checked_sub(event.confirmed_at_ms)
                    .and_then(|v| v.checked_mul(1000))
                    .ok_or(Error::Invalid)?;
                (Kind::DialogEnded, 2, Some(duration))
            }
        };
        let occurred_at_us = event
            .at_ms
            .checked_mul(1000)
            .and_then(|v| self.origin_utc_us.checked_add(v))
            .filter(|v| *v <= MAX_UTC_MICROS)
            .ok_or(Error::Invalid)?;
        let event_id = derive(&self.nonce, event.dialog, domain).ok_or(Error::Gap)?;
        if self.next_operation >= INTERNAL {
            self.gap = true;
            return Err(Error::Gap);
        }
        let record = Cdr {
            event_id,
            tenant_id: SYNTHETIC_TENANT,
            call_id,
            branch_id: None,
            kind,
            occurred_at_us,
            sip_status: None,
            duration_us,
        };
        let operation = self.next_operation;
        if self.driver.try_enqueue(operation, record).is_err() {
            self.gap = true;
            self.counters.failures = self.counters.failures.saturating_add(1);
            return Err(Error::Unavailable);
        }
        self.next_operation += 1;
        self.outstanding.insert(operation);
        self.producer_used = self.producer_used.checked_add(1).ok_or(Error::Gap)?;
        self.consumer_used = self.consumer_used.checked_add(1).ok_or(Error::Gap)?;
        self.counters.submitted = self.counters.submitted.saturating_add(1);
        Ok(Observe::Submitted)
    }
    /// Native gaps are sticky; no inferred recovery or replay occurs in-process.
    pub fn mark_gap(&mut self) {
        self.gap = true;
    }
    /// Release only unconsumed transaction credits after the native engine reaps them.
    pub fn reap(&mut self, mut live: impl FnMut(u64) -> bool) {
        let mut released = 0usize;
        self.transactions.retain(|id, credits| {
            if live(*id) {
                true
            } else {
                released += usize::from(*credits);
                false
            }
        });
        if let Some(reserved) = self.reserved.checked_sub(released) {
            self.reserved = reserved;
        } else {
            self.gap = true;
        }
    }
    /// Bounded, no disk I/O. Call on each native loop turn even when unhealthy.
    pub fn service(&mut self, now_ms: u64) {
        self.poll_completions();
        let Some(now_us) = now_ms
            .checked_mul(1000)
            .and_then(|v| self.origin_utc_us.checked_add(v))
            .filter(|v| *v <= MAX_UTC_MICROS)
        else {
            self.gap = true;
            return;
        };
        match self.driver.tick(now_us) {
            Ok(()) => {}
            Err(DriverError::Busy) => self.delivery_fault = true,
            Err(_) => self.gap = true,
        }
    }
    fn poll_completions(&mut self) {
        for _ in 0..16 {
            let Some(completion) = self.driver.poll() else {
                break;
            };
            match completion {
                Completion::Enqueued { operation, result } => {
                    if !self.outstanding.remove(&operation) {
                        self.gap = true;
                    }
                    if matches!(
                        result,
                        Enqueue::Stored | Enqueue::AlreadyPending | Enqueue::AlreadyAcknowledged
                    ) {
                        self.counters.stored = self.counters.stored.saturating_add(1);
                    }
                }
                Completion::Delivered {
                    acknowledged,
                    remaining,
                    interrupted,
                    ..
                } => {
                    self.counters.acknowledged = self
                        .counters
                        .acknowledged
                        .saturating_add(acknowledged as u64);
                    if interrupted {
                        self.delivery_fault = true;
                        self.counters.failures = self.counters.failures.saturating_add(1);
                    } else if remaining == 0 {
                        self.delivery_fault = false;
                        self.starting = false;
                    }
                }
                Completion::Pruned { removed, .. } => {
                    if let Some(used) = self.producer_used.checked_sub(removed) {
                        self.producer_used = used;
                    } else {
                        self.gap = true;
                    }
                    self.counters.pruned = self.counters.pruned.saturating_add(removed as u64);
                }
                Completion::Failed { operation, .. } => {
                    self.outstanding.remove(&operation);
                    self.gap = true;
                    self.counters.failures = self.counters.failures.saturating_add(1);
                }
            }
        }
    }
    /// Called after native processing stops, never on the SIP loop. A failure
    /// leaves the durable dirty fence in place for offline reconciliation.
    pub fn finish_clean(mut self) -> io::Result<()> {
        self.poll_completions();
        if self.gap
            || self.starting
            || self.delivery_fault
            || !self.driver.is_idle()
            || !self.outstanding.is_empty()
            || !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || self.reserved != 0
        {
            return Err(io::Error::other("CDR run requires reconciliation"));
        }
        self.run_state
            .as_ref()
            .ok_or_else(|| io::Error::other("CDR run marker unavailable"))?
            .finish()?;
        self.run_state = None;
        Ok(())
    }
    pub fn health(&self) -> Health {
        if self.gap || self.driver.is_halted() {
            Health::Gap
        } else if self.starting {
            Health::Starting
        } else if self.delivery_fault || self.outstanding.len() >= MAX_INFLIGHT_COMMANDS {
            Health::Degraded
        } else if self.transactions.len() >= MAX_TRACKED || !self.room(2) {
            Health::Capacity
        } else {
            Health::Ready
        }
    }
}

#[cfg(test)]
mod tests;
