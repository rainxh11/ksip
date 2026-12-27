//! Compact scan data for retained transactions. The native owner is the
//! only writer. Any mutable borrow invalidates the entire derived record.
use super::Transaction;
use std::ops::{Deref, DerefMut};
use std::sync::OnceLock;

pub(super) struct Slot {
    inner: Box<Transaction>,
    scan: OnceLock<Scan>,
}

struct Scan {
    id: super::TransactionId,
    next: Option<u64>,
    call: u64,
    digest: bool,
    answers: bool,
    refresh: bool,
}

pub(super) fn fingerprint(id: &str) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut hash = DefaultHasher::new();
    hash.write(id.as_bytes());
    hash.finish()
}

impl Slot {
    pub(super) fn new(tx: Transaction) -> Self {
        Self {
            inner: Box::new(tx),
            scan: OnceLock::new(),
        }
    }

    fn scan(&self) -> &Scan {
        self.scan.get_or_init(|| {
            let tx = &self.inner;
            let next = if tx.reserved {
                None
            } else {
                let mut at = tx.deadline;
                for deadline in [
                    tx.cancel_invite_deadline
                        .filter(|_| tx.last_status.is_none_or(|s| s < 200)),
                    tx.retransmit,
                    tx.cancel_retransmit,
                    tx.cancel_deadline
                        .filter(|_| tx.cancel_retransmit.is_some()),
                    tx.server_retransmit,
                    tx.operation_deadline,
                    tx.media_pending.as_ref().map(|p| p.deadline),
                    tx.fork_answers.iter().filter_map(|a| a.deadline()).min(),
                    tx.media_cleanup_at,
                ]
                .into_iter()
                .flatten()
                {
                    at = at.min(deadline);
                }
                Some(at)
            };
            Scan {
                id: tx.id,
                next,
                call: fingerprint(&tx.key.call_id),
                digest: tx.digest.is_some(),
                answers: !tx.fork_answers.is_empty(),
                refresh: tx.refresh.is_some(),
            }
        })
    }

    pub(super) fn due(&self, now: u64) -> bool {
        self.scan().next.is_some_and(|at| at <= now)
    }

    // A match only enables the full native key check. Never authorize by hash.
    pub(super) fn may_match(&self, call: u64) -> bool {
        self.scan().call == call
    }

    pub(super) fn has_digest(&self) -> bool {
        self.scan().digest
    }

    pub(super) fn has_answers(&self) -> bool {
        self.scan().answers
    }

    pub(super) fn has_refresh(&self) -> bool {
        self.scan().refresh
    }

    pub(super) fn cached_id(&self) -> super::TransactionId {
        self.scan().id
    }
}

impl Deref for Slot {
    type Target = Transaction;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for Slot {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.scan.take();
        &mut self.inner
    }
}
