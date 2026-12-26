//! Bounded native ownership for fork media cleanup. No relay I/O occurs here.
use super::{MediaPhase, MediaWork, TransactionId};

const MAX_TAGS: usize = 8;
const IDS_PER_BRANCH: u64 = (MAX_TAGS as u64) * 2 + 1;
pub(super) const FORK_OPERATION_IDS: u64 = IDS_PER_BRANCH * 2;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Branch {
    pub parent: TransactionId,
    pub generation: u64,
    pub call_id: String,
    pub from_tag: String,
    pub relay_branch: String,
    pub source_ip: std::net::IpAddr,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Succeeded,
    Uncertain,
}

struct Cleanup {
    work: MediaWork,
    state: State,
}

struct Slot {
    branch: Branch,
    operation_start: u64,
    sealed: bool,
    offer_started: bool,
    tags: Vec<String>,
    cleanups: Vec<Cleanup>,
}

fn valid_atom(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|byte| (33..=126).contains(&byte))
}

pub(super) struct Book {
    capacity: usize,
    slots: Vec<Slot>,
}

pub(super) fn same_work(a: &MediaWork, b: &MediaWork) -> bool {
    a.id == b.id
        && a.revision == b.revision
        && a.generation == b.generation
        && a.phase == b.phase
        && a.call_id == b.call_id
        && a.from_tag == b.from_tag
        && a.relay_branch == b.relay_branch
        && a.seal_branch == b.seal_branch
        && a.to_tag == b.to_tag
        && a.sdp == b.sdp
        && a.source_ip == b.source_ip
}

impl Book {
    pub fn owns_operation(&self, id: TransactionId, generation: u64) -> bool {
        self.slots.iter().any(|slot| {
            slot.branch.generation == generation
                && (slot.branch.parent == id
                    || (slot.operation_start..slot.operation_start + IDS_PER_BRANCH)
                        .contains(&id.0))
        })
    }
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            slots: Vec::new(),
        }
    }

    /// Both branch credits are reserved atomically before either offer starts.
    pub fn reserve_pair(&mut self, first: Branch, second: Branch, operation_start: u64) -> bool {
        let Some(operation_end) = operation_start.checked_add(FORK_OPERATION_IDS) else {
            return false;
        };
        if self.slots.len().saturating_add(2) > self.capacity
            || first.parent == second.parent
            || first.relay_branch == second.relay_branch
            || first.generation != second.generation
            || first.call_id != second.call_id
            || first.from_tag != second.from_tag
            || first.source_ip != second.source_ip
            || first.parent.0 == 0
            || second.parent.0 == 0
            || !valid_atom(&first.call_id)
            || !valid_atom(&first.from_tag)
            || !valid_atom(&first.relay_branch)
            || !valid_atom(&second.relay_branch)
            || operation_start == 0
            || (operation_start..operation_end).contains(&first.parent.0)
            || (operation_start..operation_end).contains(&second.parent.0)
            || self.slots.iter().any(|slot| {
                slot.branch.parent == first.parent
                    || slot.branch.parent == second.parent
                    || slot.branch.relay_branch == first.relay_branch
                    || slot.branch.relay_branch == second.relay_branch
                    || (operation_start..operation_end).contains(&slot.branch.parent.0)
                    || (slot.operation_start < operation_end
                        && operation_start < slot.operation_start + IDS_PER_BRANCH)
                    || (slot.operation_start..slot.operation_start + IDS_PER_BRANCH)
                        .contains(&first.parent.0)
                    || (slot.operation_start..slot.operation_start + IDS_PER_BRANCH)
                        .contains(&second.parent.0)
            })
            || self
                .slots
                .iter()
                .flat_map(|slot| &slot.cleanups)
                .any(|cleanup| cleanup.work.id == first.parent || cleanup.work.id == second.parent)
        {
            return false;
        }
        self.slots.push(Slot {
            branch: first,
            operation_start,
            sealed: false,
            offer_started: false,
            tags: Vec::new(),
            cleanups: Vec::new(),
        });
        self.slots.push(Slot {
            branch: second,
            operation_start: operation_start + IDS_PER_BRANCH,
            sealed: false,
            offer_started: false,
            tags: Vec::new(),
            cleanups: Vec::new(),
        });
        true
    }

    /// Roll back only unused credits before any media work was emitted.
    pub fn rollback_pair(
        &mut self,
        first: TransactionId,
        second: TransactionId,
        generation: u64,
    ) -> bool {
        if first == second
            || ![first, second].iter().all(|id| {
                self.slots.iter().any(|slot| {
                    slot.branch.parent == *id
                        && slot.branch.generation == generation
                        && !slot.sealed
                        && slot.tags.is_empty()
                        && slot.cleanups.is_empty()
                })
            })
        {
            return false;
        }
        self.slots.retain(|slot| {
            !(slot.branch.generation == generation
                && (slot.branch.parent == first || slot.branch.parent == second))
        });
        true
    }

    pub fn mark_offer_started(&mut self, parent: TransactionId, generation: u64) -> bool {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.branch.parent == parent && slot.branch.generation == generation)
        else {
            return false;
        };
        if slot.sealed || slot.offer_started {
            return false;
        }
        slot.offer_started = true;
        true
    }

    /// Only a reserved serial branch that never staged an offer is discardable.
    pub fn discard_unstarted(&mut self, parent: TransactionId, generation: u64) -> bool {
        let Some(index) = self.slots.iter().position(|slot| {
            slot.branch.parent == parent
                && slot.branch.generation == generation
                && !slot.sealed
                && !slot.offer_started
                && slot.tags.is_empty()
                && slot.cleanups.is_empty()
        }) else {
            return false;
        };
        self.slots.swap_remove(index);
        true
    }

    /// Register a correlated accepted tag before exposing its answer.
    pub fn register_tag(&mut self, parent: TransactionId, generation: u64, tag: &str) -> bool {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.branch.parent == parent && slot.branch.generation == generation)
        else {
            return false;
        };
        if !slot.offer_started {
            return false;
        }
        if slot.tags.iter().any(|existing| existing == tag) {
            return true;
        }
        if slot.sealed || !valid_atom(tag) || slot.tags.len() >= MAX_TAGS {
            return false;
        }
        slot.tags.push(tag.to_owned());
        true
    }

    /// IDs are reserved from the Engine allocator before either offer starts.
    pub fn answer_id(
        &self,
        parent: TransactionId,
        generation: u64,
        tag: &str,
    ) -> Option<TransactionId> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.branch.parent == parent && slot.branch.generation == generation)?;
        let index = slot.tags.iter().position(|existing| existing == tag)?;
        Some(TransactionId(slot.operation_start + index as u64))
    }

    pub fn cleanup_id(
        &self,
        parent: TransactionId,
        generation: u64,
        tag: Option<&str>,
    ) -> Option<TransactionId> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.branch.parent == parent && slot.branch.generation == generation)?;
        let index = match tag {
            Some(tag) => slot.tags.iter().position(|existing| existing == tag)?,
            None => MAX_TAGS,
        };
        Some(TransactionId(
            slot.operation_start + MAX_TAGS as u64 + index as u64,
        ))
    }

    /// Stage base deletion only after sealing and confirmed tagged cleanup.
    pub fn issue_base_if_ready(
        &mut self,
        parent: TransactionId,
        generation: u64,
    ) -> Option<MediaWork> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.branch.parent == parent && slot.branch.generation == generation)?;
        if !slot.sealed
            || !slot.offer_started
            || slot
                .cleanups
                .iter()
                .any(|cleanup| cleanup.work.to_tag.is_none())
        {
            return None;
        }
        let work = MediaWork {
            id: self.cleanup_id(parent, generation, None)?,
            revision: 1,
            generation,
            phase: MediaPhase::Delete,
            call_id: slot.branch.call_id.clone(),
            from_tag: slot.branch.from_tag.clone(),
            relay_branch: slot.branch.relay_branch.clone(),
            seal_branch: true,
            to_tag: None,
            sdp: Vec::new(),
            source_ip: slot.branch.source_ip,
        };
        self.issue(parent, work.clone()).then_some(work)
    }

    /// Close the native late-response window; tags remain owned until deleted.
    pub fn seal(&mut self, parent: TransactionId, generation: u64) -> bool {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.branch.parent == parent && slot.branch.generation == generation)
        else {
            return false;
        };
        if !slot.offer_started {
            return false;
        }
        slot.sealed = true;
        true
    }

    /// The caller allocates a process-unique operation ID before issuing work.
    pub fn issue(&mut self, parent: TransactionId, work: MediaWork) -> bool {
        if work.phase != MediaPhase::Delete
            || !work.sdp.is_empty()
            || work.id.0 == 0
            || work.id == parent
            || work.seal_branch != work.to_tag.is_none()
            || self.slots.iter().any(|slot| slot.branch.parent == work.id)
            || self
                .slots
                .iter()
                .flat_map(|slot| &slot.cleanups)
                .any(|cleanup| cleanup.work.id == work.id)
        {
            return false;
        }
        let Some(slot) = self.slots.iter_mut().find(|slot| {
            slot.branch.parent == parent
                && slot.branch.generation == work.generation
                && slot.branch.call_id == work.call_id
                && slot.branch.from_tag == work.from_tag
                && slot.branch.relay_branch == work.relay_branch
                && slot.branch.source_ip == work.source_ip
        }) else {
            return false;
        };
        if !slot.offer_started {
            return false;
        }
        let index = match &work.to_tag {
            Some(tag) => match slot.tags.iter().position(|existing| existing == tag) {
                Some(index) => index,
                None => return false,
            },
            None => MAX_TAGS,
        };
        if work.id.0 != slot.operation_start + MAX_TAGS as u64 + index as u64 {
            return false;
        }
        if slot
            .cleanups
            .iter()
            .any(|cleanup| cleanup.work.to_tag == work.to_tag)
        {
            return false;
        }
        match &work.to_tag {
            Some(tag) if !slot.tags.contains(tag) => return false,
            None if !slot.sealed
                || slot.tags.iter().any(|tag| {
                    !slot.cleanups.iter().any(|cleanup| {
                        cleanup.work.to_tag.as_ref() == Some(tag)
                            && cleanup.state == State::Succeeded
                    })
                }) =>
            {
                return false;
            }
            _ => {}
        }
        slot.cleanups.push(Cleanup {
            work,
            state: State::Pending,
        });
        true
    }

    pub fn current(&self, work: &MediaWork) -> bool {
        self.slots
            .iter()
            .flat_map(|slot| &slot.cleanups)
            .any(|cleanup| cleanup.state == State::Pending && same_work(&cleanup.work, work))
    }

    pub fn parent(&self, work: &MediaWork) -> Option<TransactionId> {
        self.slots
            .iter()
            .find(|slot| {
                slot.cleanups.iter().any(|cleanup| {
                    cleanup.state == State::Pending && same_work(&cleanup.work, work)
                })
            })
            .map(|slot| slot.branch.parent)
    }

    /// Indeterminate failures remain pinned and are never replayed.
    pub fn finish(
        &mut self,
        id: TransactionId,
        revision: u64,
        generation: u64,
        succeeded: bool,
    ) -> Option<TransactionId> {
        let slot = self.slots.iter_mut().find(|slot| {
            slot.cleanups.iter().any(|cleanup| {
                cleanup.work.id == id
                    && cleanup.work.revision == revision
                    && cleanup.work.generation == generation
                    && cleanup.state == State::Pending
            })
        })?;
        let cleanup = slot.cleanups.iter_mut().find(|cleanup| {
            cleanup.work.id == id
                && cleanup.work.revision == revision
                && cleanup.work.generation == generation
                && cleanup.state == State::Pending
        })?;
        cleanup.state = if succeeded {
            State::Succeeded
        } else {
            State::Uncertain
        };
        Some(slot.branch.parent)
    }

    pub fn release(&mut self, parent: TransactionId, generation: u64) -> bool {
        let Some(index) = self.slots.iter().position(|slot| {
            slot.branch.parent == parent
                && slot.branch.generation == generation
                && slot.sealed
                && slot.cleanups.iter().any(|cleanup| {
                    cleanup.work.to_tag.is_none() && cleanup.state == State::Succeeded
                })
        }) else {
            return false;
        };
        self.slots.swap_remove(index);
        true
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn contains(&self, parent: TransactionId, generation: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.branch.parent == parent && slot.branch.generation == generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn branch(id: u64, via: &str) -> Branch {
        Branch {
            parent: TransactionId(id),
            generation: 1,
            call_id: "call".into(),
            from_tag: "from".into(),
            relay_branch: via.into(),
            source_ip: "10.2.0.4".parse().unwrap(),
        }
    }
    fn work(id: u64, via: &str, tag: Option<&str>) -> MediaWork {
        MediaWork {
            id: TransactionId(id),
            revision: 1,
            generation: 1,
            phase: MediaPhase::Delete,
            call_id: "call".into(),
            from_tag: "from".into(),
            relay_branch: via.into(),
            seal_branch: tag.is_none(),
            to_tag: tag.map(str::to_owned),
            sdp: Vec::new(),
            source_ip: "10.2.0.4".parse().unwrap(),
        }
    }
    #[test]
    fn reservations_are_atomic_bounded_and_scoped() {
        let mut book = Book::new(3);
        assert!(!book.reserve_pair(branch(1, "a"), branch(2, "b"), u64::MAX - 1));
        assert!(!book.reserve_pair(branch(1, "a"), branch(1, "b"), 100));
        assert_eq!(book.len(), 0);
        assert!(book.reserve_pair(branch(1, "a"), branch(2, "b"), 100));
        assert!(!book.rollback_pair(TransactionId(1), TransactionId(1), 1));
        assert!(!book.reserve_pair(branch(3, "c"), branch(4, "d"), 200));
        assert_eq!(book.len(), 2);
        assert!(!book.register_tag(TransactionId(2), 2, "x"));
        assert!(book.mark_offer_started(TransactionId(1), 1));
        assert!(!book.register_tag(TransactionId(1), 1, "bad tag"));
        for i in 0..MAX_TAGS {
            assert!(book.register_tag(TransactionId(1), 1, &format!("t{i}")));
        }
        assert!(!book.register_tag(TransactionId(1), 1, "overflow"));
        assert!(!book.issue(TransactionId(2), work(108, "a", Some("t0"))));
        assert!(!book.issue(TransactionId(1), work(2, "a", Some("t0"))));
        assert_eq!(
            book.answer_id(TransactionId(1), 1, "t0"),
            Some(TransactionId(100))
        );
        assert_eq!(
            book.cleanup_id(TransactionId(1), 1, Some("t0")),
            Some(TransactionId(108))
        );
        assert_eq!(
            book.cleanup_id(TransactionId(1), 1, None),
            Some(TransactionId(116))
        );
    }

    #[test]
    fn rollback_only_removes_unexposed_pair() {
        let mut book = Book::new(4);
        assert!(book.reserve_pair(branch(1, "a"), branch(2, "b"), 100));
        assert!(!book.rollback_pair(TransactionId(1), TransactionId(2), 2));
        assert!(book.rollback_pair(TransactionId(1), TransactionId(2), 1));
        assert_eq!(book.len(), 0);
        assert!(book.reserve_pair(branch(3, "c"), branch(4, "d"), 100));
        assert!(book.mark_offer_started(TransactionId(3), 1));
        assert!(book.register_tag(TransactionId(3), 1, "tag"));
        assert!(!book.rollback_pair(TransactionId(3), TransactionId(4), 1));
        assert_eq!(book.len(), 2);
    }
    #[test]
    fn cleanup_requires_exact_work_and_pins_uncertain_effects() {
        let mut book = Book::new(4);
        assert!(book.reserve_pair(branch(1, "a"), branch(2, "b"), 100));
        assert!(book.mark_offer_started(TransactionId(1), 1));
        assert!(book.register_tag(TransactionId(1), 1, "one"));
        assert!(!book.issue(TransactionId(1), work(116, "a", None)));
        let ticket = work(108, "a", Some("one"));
        assert!(book.issue(TransactionId(1), ticket.clone()));
        assert!(!book.reserve_pair(branch(108, "c"), branch(3, "d"), 200));
        assert!(book.current(&ticket));
        let mut forged = ticket.clone();
        forged.relay_branch = "b".into();
        assert!(!book.current(&forged));
        assert!(book.finish(ticket.id, 2, 1, true).is_none());
        assert_eq!(book.finish(ticket.id, 1, 1, false), Some(TransactionId(1)));
        assert!(!book.current(&ticket));
        assert!(!book.issue(TransactionId(1), work(109, "a", Some("one"))));
        assert!(book.seal(TransactionId(1), 1));
        assert!(!book.issue(TransactionId(1), work(116, "a", None)));
        assert!(!book.release(TransactionId(1), 1));
        assert_eq!(book.len(), 2);
    }
    #[test]
    fn branch_releases_only_after_tag_and_base_cleanup() {
        let mut book = Book::new(2);
        assert!(book.reserve_pair(branch(1, "a"), branch(2, "b"), 100));
        assert!(book.mark_offer_started(TransactionId(1), 1));
        assert!(book.register_tag(TransactionId(1), 1, "one"));
        let tagged = work(108, "a", Some("one"));
        assert!(book.issue(TransactionId(1), tagged.clone()));
        assert!(book.seal(TransactionId(1), 1));
        assert!(!book.register_tag(TransactionId(1), 1, "late"));
        assert!(book.issue_base_if_ready(TransactionId(1), 1).is_none());
        assert!(!book.issue(TransactionId(1), work(116, "a", None)));
        assert_eq!(
            book.finish(tagged.id, tagged.revision, tagged.generation, true),
            Some(TransactionId(1))
        );
        let base = book.issue_base_if_ready(TransactionId(1), 1).unwrap();
        assert_eq!(base.id, TransactionId(116));
        assert!(book.issue_base_if_ready(TransactionId(1), 1).is_none());
        assert_eq!(
            book.finish(base.id, base.revision, base.generation, true),
            Some(TransactionId(1))
        );
        assert!(book.release(TransactionId(1), 1));
        assert_eq!(book.len(), 1);
    }
}
