//! Fixed-cardinality service observations. No URI, key, query or error text.
use crate::trace::{Context, Facts};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

static ACTIVE: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static DENIED: AtomicU64 = AtomicU64::new(0);
static CANCELED: AtomicU64 = AtomicU64::new(0);
static UNKNOWN: AtomicU64 = AtomicU64::new(0);
static DEADLINES: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static STORES: AtomicU64 = AtomicU64::new(0);
static STORES_CREATED: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

pub struct StoreLease;
impl StoreLease {
    pub fn acquire() -> Self {
        let active = STORES.fetch_add(1, Relaxed) + 1;
        STORES_CREATED.fetch_add(1, Relaxed);
        PEAK.fetch_max(active, Relaxed);
        Self
    }
}
impl Drop for StoreLease {
    fn drop(&mut self) {
        STORES.fetch_sub(1, Relaxed);
    }
}

#[derive(Clone, Copy, Default)]
pub struct Correlation {
    pub trace: Context,
    pub facts: Facts,
}
pub struct Span {
    name: &'static str,
    correlation: Correlation,
    start: Instant,
    outcome: Outcome,
}
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Outcome {
    Success = 1,
    Denied,
    Canceled,
    Unknown,
    Deadline,
    Failed,
}
impl Correlation {
    pub fn start(self, name: &'static str, operation: u64) -> Span {
        ACTIVE.fetch_add(1, Relaxed);
        TOTAL.fetch_add(1, Relaxed);
        let mut correlation = self;
        correlation.facts.operation = operation;
        Span {
            name,
            correlation,
            start: Instant::now(),
            outcome: Outcome::Canceled,
        }
    }
}
impl Span {
    pub fn result(&mut self, outcome: Outcome) {
        self.outcome = outcome;
    }
    pub fn bytes(&mut self, n: usize) {
        self.correlation.facts.io_bytes = n as u64;
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Relaxed);
        let counter = match self.outcome {
            Outcome::Success => None,
            Outcome::Denied => Some(&DENIED),
            Outcome::Canceled => Some(&CANCELED),
            Outcome::Unknown => Some(&UNKNOWN),
            Outcome::Deadline => Some(&DEADLINES),
            Outcome::Failed => Some(&FAILED),
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Relaxed);
        }
        let mut facts = self.correlation.facts;
        facts.elapsed = self.start.elapsed();
        facts.io_outcome = self.outcome as u64;
        self.correlation.trace.emit(self.name, facts);
    }
}
pub(crate) fn metrics() -> String {
    let mut output = String::new();
    for (key, value) in [
        ("operations_total", &TOTAL),
        ("active", &ACTIVE),
        ("denied_total", &DENIED),
        ("canceled_total", &CANCELED),
        ("unknown_total", &UNKNOWN),
        ("deadlines_total", &DEADLINES),
        ("failed_total", &FAILED),
        ("stores", &STORES),
        ("stores_created_total", &STORES_CREATED),
        ("stores_peak", &PEAK),
    ] {
        use std::fmt::Write;
        let _ = writeln!(output, "ksip_io_{key} {}", value.load(Relaxed));
    }
    output
}
