//! Serialized, bounded parked INVITE ownership. Integration must run each event
//! on the native transaction owner and must recheck the committed registration
//! and transaction in the claim callback. Callbacks commit local state only;
//! the caller dispatches any returned effects after the callback completes.
use crate::deferred::{Deferred, Error, Identity, Limits};
use ksip_sip::{Message, StartLine};
use std::collections::BTreeMap;

/// Host-issued, non-secret references. Never derive these from a push token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Correlation {
    pub device: u64,
    pub push: u64,
}

struct Parked {
    identity: Identity,
    correlation: Correlation,
    revision: u64,
    deadline: u64,
    original: Message,
}

/// Owns one primary registration wait per transaction. Generation pins are
/// retained by the deferred owner until claim, decline, cancellation or expiry.
pub struct Parking<G> {
    deferred: Deferred<G>,
    parked: BTreeMap<u64, Parked>,
}

impl<G> Parking<G> {
    pub fn new(mut limits: Limits) -> Result<Self, Error> {
        limits.max_ttl = limits.max_ttl.min(30_000);
        Ok(Self {
            deferred: Deferred::new(limits)?,
            parked: BTreeMap::new(),
        })
    }

    /// Commit the wait before issuing any push effect. `revision` is the native
    /// transaction revision. The caller must retain and retransmit a tagged 180
    /// through its own SIP transaction machinery.
    #[allow(clippy::too_many_arguments)]
    pub fn park(
        &mut self,
        id: u64,
        identity: Identity,
        correlation: Correlation,
        revision: u64,
        registration_revision: u64,
        now: u64,
        deadline: u64,
        original: Message,
        pin: G,
    ) -> Result<(), Error> {
        if correlation.device == 0
            || correlation.push == 0
            || revision == 0
            || !matches!(original.start_line(), StartLine::Request { method, .. } if method == "INVITE")
        {
            return Err(Error::InvalidIdentity);
        }
        self.deferred.watch(
            id,
            identity.clone(),
            registration_revision,
            deadline,
            now,
            pin,
        )?;
        self.parked.insert(
            id,
            Parked {
                identity,
                correlation,
                revision,
                deadline,
                original,
            },
        );
        Ok(())
    }

    /// A committed registrar event or post-watch snapshot is a hint only.
    pub fn notify(&self, identity: &Identity, registration_revision: u64, now: u64) -> Vec<u64> {
        self.deferred.notify(identity, registration_revision, now)
    }

    /// The callback must atomically recheck the committed device binding, flow,
    /// registration revision, transaction revision and cancellation/final state,
    /// then commit exactly one native branch. Return effects without sending them.
    /// Both the callback and this method must be serialized with native CANCEL and
    /// timer processing; no guest execution or network I/O is permitted inside.
    #[allow(clippy::too_many_arguments)]
    pub fn claim<R, F>(
        &mut self,
        id: u64,
        identity: &Identity,
        device: u64,
        registration_revision: u64,
        now: u64,
        commit: F,
    ) -> Result<R, Error>
    where
        F: FnOnce(&Message, u64) -> Option<R>,
    {
        let p = self.parked.get(&id).ok_or(Error::Missing)?;
        if &p.identity != identity || p.correlation.device != device || device == 0 {
            return Err(Error::InvalidIdentity);
        }
        let binding = device.to_string();
        let mut result = None;
        self.deferred.commit(
            id,
            identity,
            registration_revision,
            &binding,
            0,
            now,
            || {
                result = commit(&p.original, p.revision);
                result.is_some()
            },
        )?;
        self.parked.remove(&id);
        self.deferred.close(id);
        Ok(result.expect("successful commit returns an effect"))
    }

    /// An authenticated decline must match the host-issued correlation and win
    /// the same serialized transaction race before a native 486 can be committed.
    pub fn decline<R, F>(
        &mut self,
        id: u64,
        identity: &Identity,
        correlation: Correlation,
        now: u64,
        commit: F,
    ) -> Result<R, Error>
    where
        F: FnOnce(&Message, u64) -> Option<R>,
    {
        let p = self.parked.get(&id).ok_or(Error::Missing)?;
        if &p.identity != identity || p.correlation != correlation {
            return Err(Error::InvalidIdentity);
        }
        if now >= p.deadline {
            return Err(Error::Expired);
        }
        let result = commit(&p.original, p.revision).ok_or(Error::Rejected)?;
        self.parked.remove(&id);
        self.deferred.close(id);
        Ok(result)
    }

    /// Invoke after the native owner commits cancellation or termination.
    pub fn close(&mut self, id: u64) -> bool {
        let removed = self.parked.remove(&id).is_some();
        self.deferred.close(id);
        removed
    }

    /// Invoke after native timeout handling at the same monotonic instant.
    pub fn expire(&mut self, now: u64) -> usize {
        let before = self.parked.len();
        self.parked.retain(|_, p| now < p.deadline);
        self.deferred.expire(now);
        before - self.parked.len()
    }
    pub fn len(&self) -> usize {
        self.parked.len()
    }
    pub fn is_empty(&self) -> bool {
        self.parked.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ksip_sip::ParseLimits;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Pin(Arc<AtomicUsize>);
    impl Drop for Pin {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn setup() -> Parking<Pin> {
        Parking::new(Limits {
            max_waits: 4,
            max_per_tenant: 2,
            max_per_aor: 2,
            max_attempts_per_wait: 1,
            max_ttl: 60_000,
        })
        .unwrap()
    }
    fn identity(t: &str) -> Identity {
        Identity {
            tenant: t.into(),
            aor: "sip:100@example.test".into(),
        }
    }
    fn invite() -> Message {
        Message::parse_datagram(b"INVITE sip:100@example.test SIP/2.0\r\nVia: SIP/2.0/UDP a.test;branch=z9hG4bK-1\r\nFrom: <sip:1@example.test>;tag=1\r\nTo: <sip:100@example.test>\r\nCall-ID: 1\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", &ParseLimits::default()).unwrap()
    }
    fn correlation() -> Correlation {
        Correlation {
            device: 12,
            push: 42,
        }
    }
    #[test]
    fn claim_is_single_and_requires_identity_and_fresh_native_validation() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut p = setup();
        let a = identity("a");
        p.park(
            1,
            a.clone(),
            correlation(),
            7,
            3,
            0,
            30_000,
            invite(),
            Pin(drops.clone()),
        )
        .unwrap();
        assert_eq!(p.notify(&a, 4, 1), vec![1]);
        assert_eq!(
            p.claim(1, &identity("b"), 12, 4, 1, |_, _| Some(())),
            Err(Error::InvalidIdentity)
        );
        assert_eq!(
            p.claim(1, &a, 13, 4, 1, |_, _| Some(())),
            Err(Error::InvalidIdentity)
        );
        assert_eq!(
            p.claim(1, &a, 12, 2, 1, |_, _| Some(())),
            Err(Error::StaleRevision)
        );
        assert_eq!(
            p.claim(1, &a, 12, 4, 1, |_, _| None::<()>),
            Err(Error::Rejected)
        );
        assert_eq!(
            p.claim(1, &a, 12, 4, 1, |m, rev| {
                assert_eq!(m, &invite());
                assert_eq!(rev, 7);
                Some(99)
            }),
            Ok(99)
        );
        assert_eq!(
            p.claim(1, &a, 12, 4, 1, |_, _| Some(1)),
            Err(Error::Missing)
        );
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn cancel_timeout_and_decline_are_terminal_and_release_pins() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut p = setup();
        let a = identity("a");
        p.park(
            1,
            a.clone(),
            correlation(),
            1,
            0,
            0,
            30_000,
            invite(),
            Pin(drops.clone()),
        )
        .unwrap();
        assert_eq!(
            p.decline(
                1,
                &a,
                Correlation {
                    device: 12,
                    push: 99
                },
                1,
                |_, _| Some(486)
            ),
            Err(Error::InvalidIdentity)
        );
        assert!(p.close(1));
        assert_eq!(
            p.claim(1, &a, 12, 1, 1, |_, _| Some(())),
            Err(Error::Missing)
        );
        p.park(
            2,
            a.clone(),
            correlation(),
            1,
            0,
            0,
            30_000,
            invite(),
            Pin(drops.clone()),
        )
        .unwrap();
        assert_eq!(
            p.claim(2, &a, 12, 1, 30_000, |_, _| Some(())),
            Err(Error::Expired)
        );
        assert_eq!(p.expire(30_000), 1);
        p.park(
            3,
            a.clone(),
            correlation(),
            1,
            0,
            0,
            30_000,
            invite(),
            Pin(drops.clone()),
        )
        .unwrap();
        assert_eq!(
            p.decline(3, &a, correlation(), 1, |_, _| Some(486)),
            Ok(486)
        );
        assert_eq!(
            p.claim(3, &a, 12, 1, 1, |_, _| Some(())),
            Err(Error::Missing)
        );
        assert!(p.is_empty());
        assert_eq!(drops.load(Ordering::SeqCst), 3);
    }
    #[test]
    fn bounded_thirty_second_deadline() {
        let mut p = setup();
        let drops = Arc::new(AtomicUsize::new(0));
        assert_eq!(
            p.park(
                1,
                identity("a"),
                correlation(),
                1,
                0,
                0,
                30_001,
                invite(),
                Pin(drops)
            ),
            Err(Error::InvalidDeadline)
        );
    }
}
