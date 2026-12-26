//! Bounded, host-only dialog transition observations. This is not a durable
//! journal and an overflow can lose closed-dialog history irrecoverably.
use super::{Action, Dialog, Engine, Transaction, TransactionId, dialog_delete, flow::Endpoint};

/// Numeric correlation is unique only within one native Engine lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DialogId(u64);
impl DialogId {
    pub fn get(self) -> u64 {
        self.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    Bye,
    Expired,
    Disconnected,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Confirmed,
    Ended(EndReason),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialogEvent {
    pub id: DialogId,
    pub transaction: TransactionId,
    pub generation: u64,
    pub revision: u64,
    pub at_ms: u64,
    pub confirmed_at_ms: u64,
    pub kind: Kind,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveDialog {
    pub id: DialogId,
    pub transaction: TransactionId,
    pub generation: u64,
    pub confirmed_at_ms: u64,
}
pub struct Drain {
    pub events: Vec<DialogEvent>,
    pub gap: bool,
}
/// `complete` refers only to the active set; lost closed-dialog history cannot
/// be reconstructed from this snapshot.
pub struct Snapshot {
    pub revision: u64,
    pub active: Vec<ActiveDialog>,
    pub gap: bool,
    pub complete: bool,
}

struct SeenDialog {
    call_id: String,
    caller_tag: String,
    callee_tag: String,
}

pub(super) struct Stream {
    history: Vec<SeenDialog>,
    max_history: usize,
    capacity: usize,
    queue: Vec<DialogEvent>,
    next_id: u64,
    revision: u64,
    last_at: u64,
    gap: bool,
    irreversible: bool,
}
impl Stream {
    pub(super) fn new(capacity: usize, max_history: usize) -> Option<Self> {
        (1..=4096).contains(&capacity).then(|| Self {
            history: Vec::new(),
            max_history,
            capacity,
            queue: Vec::new(),
            next_id: 1,
            revision: 0,
            last_at: 0,
            gap: false,
            irreversible: false,
        })
    }
    pub(super) fn blocked(&self) -> bool {
        self.gap
            || self.queue.len() >= self.capacity
            || self.irreversible
            || self.history.len() >= self.max_history
    }
    pub(super) fn untracked_confirmation(&mut self) {
        self.revision = self.revision.saturating_add(1);
        self.gap = true;
        self.irreversible = true;
    }
    pub(super) fn seen(&self, call_id: &str, caller_tag: &str, callee_tag: &str) -> bool {
        self.history.iter().any(|d| {
            d.call_id == call_id && d.caller_tag == caller_tag && d.callee_tag == callee_tag
        })
    }
    pub(super) fn prune(&mut self, transactions: &[Transaction], dialogs: &[Dialog]) {
        self.history.retain(|d| {
            transactions.iter().any(|t| {
                t.key.method == "INVITE"
                    && t.key.call_id == d.call_id
                    && t.key.from_tag.as_deref() == Some(&d.caller_tag)
            }) || dialogs.iter().any(|active| {
                active.call_id == d.call_id
                    && active.caller_tag == d.caller_tag
                    && active.callee_tag == d.callee_tag
            })
        });
    }
    pub(super) fn confirm(
        &mut self,
        transaction: TransactionId,
        generation: u64,
        now: u64,
        call_id: &str,
        caller_tag: &str,
        callee_tag: &str,
    ) -> Option<ActiveDialog> {
        fn copy_bounded(value: &str) -> Option<String> {
            if value.len() > 512 {
                return None;
            }
            let mut result = String::new();
            result.try_reserve_exact(value.len()).ok()?;
            result.push_str(value);
            Some(result)
        }
        let identity = (|| {
            Some(SeenDialog {
                call_id: copy_bounded(call_id)?,
                caller_tag: copy_bounded(caller_tag)?,
                callee_tag: copy_bounded(callee_tag)?,
            })
        })();
        if self.history.len() >= self.max_history
            || self.history.try_reserve(1).is_err()
            || identity.is_none()
        {
            self.untracked_confirmation();
            return None;
        }
        self.history.push(identity?);
        if self.next_id == u64::MAX {
            self.gap = true;
            self.irreversible = true;
            return None;
        }
        let active = ActiveDialog {
            id: DialogId(self.next_id),
            transaction,
            generation,
            confirmed_at_ms: now,
        };
        self.next_id += 1;
        self.record(active, Kind::Confirmed, now);
        Some(active)
    }
    pub(super) fn record(&mut self, active: ActiveDialog, kind: Kind, now: u64) {
        let Some(revision) = self.revision.checked_add(1) else {
            self.gap = true;
            self.irreversible = true;
            return;
        };
        self.revision = revision;
        if now < self.last_at {
            self.gap = true;
            return;
        }
        self.last_at = now;
        if self.gap || self.queue.len() >= self.capacity || self.queue.try_reserve(1).is_err() {
            self.gap = true;
            return;
        }
        self.queue.push(DialogEvent {
            id: active.id,
            transaction: active.transaction,
            generation: active.generation,
            revision,
            at_ms: now,
            confirmed_at_ms: active.confirmed_at_ms,
            kind,
        });
    }
}

impl Engine {
    /// Enable before any native transaction or dialog exists. The host must
    /// serialize drains and reconcile gaps; no network, guest, or disk I/O runs.
    pub fn enable_dialog_events(&mut self, capacity: usize) -> bool {
        if self.dialog_events.is_some()
            || !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || self.config.max_transactions == 0
            || self.config.max_transactions > 4096
        {
            return false;
        }
        let Some(stream) = Stream::new(capacity, self.config.max_transactions * 2) else {
            return false;
        };
        self.dialog_events = Some(stream);
        true
    }
    /// Returns ordered events and a sticky gap flag. Draining alone does not
    /// acknowledge a gap or recover an unobserved ended dialog.
    pub fn drain_dialog_events(&mut self) -> Option<Drain> {
        let stream = self.dialog_events.as_mut()?;
        Some(Drain {
            events: std::mem::take(&mut stream.queue),
            gap: stream.gap,
        })
    }
    /// Capture current confirmed active IDs at one native revision. Failed or
    /// pending media dialogs are excluded. `complete=false` cannot be cleared.
    pub fn dialog_event_snapshot(&self) -> Option<Snapshot> {
        let stream = self.dialog_events.as_ref()?;
        let mut active = Vec::new();
        active.try_reserve_exact(self.dialogs.len()).ok()?;
        let mut complete = !stream.irreversible;
        for dialog in self
            .dialogs
            .iter()
            .filter(|dialog| !dialog.media || dialog.media_ready)
        {
            if let Some(event) = dialog.event {
                active.push(event);
            } else {
                complete = false;
            }
        }
        Some(Snapshot {
            revision: stream.revision,
            active,
            gap: stream.gap,
            complete,
        })
    }
    /// Clear a gap only after the queue is drained and the host has reconciled
    /// the exact current complete snapshot. This cannot recover missed endings.
    pub fn acknowledge_dialog_event_gap(&mut self, revision: u64) -> bool {
        let complete = self
            .dialog_event_snapshot()
            .is_some_and(|snapshot| snapshot.complete && snapshot.revision == revision);
        let Some(stream) = self.dialog_events.as_mut() else {
            return false;
        };
        if !complete || !stream.gap || !stream.queue.is_empty() || stream.irreversible {
            return false;
        }
        stream.gap = false;
        true
    }

    /// Mark one exact reliable connection incarnation disconnected and end its
    /// dialogs without generating SIP BYE. Existing transactions/timers remain
    /// native-owned; returned media cleanup actions must be handled by the host.
    /// A closed flow ID is retained until `release_reliable_endpoint` succeeds.
    pub fn disconnect_dialog_endpoint(
        &mut self,
        endpoint: Endpoint,
        now: u64,
    ) -> Option<Vec<Action>> {
        if !matches!(endpoint, Endpoint::Reliable { .. })
            || !self.reliable_endpoints.contains(&endpoint)
        {
            return None;
        }
        let mut actions = Vec::new();
        actions.try_reserve(self.dialogs.len()).ok()?;
        if !self.disconnected_endpoints.contains(&endpoint) {
            if self.disconnected_endpoints.len() >= 128
                || self.disconnected_endpoints.try_reserve(1).is_err()
            {
                return None;
            }
            self.disconnected_endpoints.push(endpoint);
        }
        let stream = &mut self.dialog_events;
        self.dialogs.retain(|dialog| {
            if dialog.caller_endpoint != endpoint && dialog.peer_endpoint != endpoint {
                return true;
            }
            if let (Some(stream), Some(event)) = (stream.as_mut(), dialog.event) {
                stream.record(event, Kind::Ended(EndReason::Disconnected), now);
            }
            if dialog.media {
                actions.push(dialog_delete(dialog));
            }
            false
        });
        Some(actions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, MediaPhase, RouteDecision,
        flow::{Endpoint, FlowId, ReliableTransport},
    };
    use ksip_sip::{Message, ParseLimits, StartLine};
    use std::net::SocketAddr;
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn engine(alternate: bool) -> Engine {
        Engine::new(Config {
            advertised: addr("127.0.0.1:5060"),
            trusted_ingress: addr("127.0.0.1:5061"),
            upstream: addr("127.0.0.1:5070"),
            alternate: alternate.then(|| addr("127.0.0.1:5080")),
            domain: "lab.invalid".into(),
            target_domain: "pbx.invalid".into(),
            max_transactions: 32,
        })
    }
    fn parse(raw: &str) -> Message {
        Message::parse_datagram(raw.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn invite(call: &str, via: &str) -> Message {
        parse(&format!(
            "INVITE sip:100@lab.invalid SIP/2.0\r\nVia: SIP/2.0/{via} 127.0.0.1:5061;branch=z9hG4bK-{call}\r\nFrom: <sip:caller@lab.invalid>;tag=caller\r\nTo: <sip:100@lab.invalid>\r\nCall-ID: {call}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:caller@127.0.0.1:5061>\r\nContent-Length: 0\r\n\r\n"
        ))
    }
    fn start(e: &mut Engine, call: &str, via: &str, now: u64) -> (TransactionId, Message) {
        let peer = addr("127.0.0.1:5061");
        let input = invite(call, via);
        let outcome = if via == "UDP" {
            e.receive(input, peer, now)
        } else {
            e.receive_endpoint(
                input,
                Endpoint::Reliable {
                    peer,
                    transport: ReliableTransport::Ws,
                    id: FlowId::new(1).unwrap(),
                },
                now,
            )
        };
        let (id, revision) = outcome
            .actions
            .iter()
            .find_map(|a| {
                if let Action::Route { id, revision, .. } = a {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let actions = e.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@pbx.invalid".into(),
            },
            now,
        );
        (
            id,
            actions
                .iter()
                .find_map(|a| {
                    if let Action::Send { peer, bytes } = a {
                        (*peer == addr("127.0.0.1:5070")).then(|| {
                            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
                        })
                    } else {
                        None
                    }
                })
                .unwrap(),
        )
    }
    fn response(request: &Message, code: u16, contact: Option<&str>) -> Message {
        let raw = String::from_utf8(request.local_response(code, "Test").unwrap()).unwrap();
        let raw = match contact {
            Some(contact) => raw.replace(
                "Content-Length:",
                &format!("Contact: <{contact}>\r\nContent-Length:"),
            ),
            None => raw,
        };
        parse(&raw)
    }
    fn request(method: &str, call: &str, tag: &str, seq: u32, via: &str) -> Message {
        parse(&format!(
            "{method} sip:100@127.0.0.1:5070 SIP/2.0\r\nVia: SIP/2.0/{via} 127.0.0.1:5061;branch=z9hG4bK-{call}-{method}-{seq}\r\nFrom: <sip:caller@lab.invalid>;tag=caller\r\nTo: <sip:100@lab.invalid>;tag={tag}\r\nCall-ID: {call}\r\nCSeq: {seq} {method}\r\nMax-Forwards: 70\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nContent-Length: 0\r\n\r\n"
        ))
    }
    fn forwarded(actions: &[Action]) -> Message {
        let bytes = actions
            .iter()
            .find_map(|a| {
                if let Action::Send { peer, bytes } = a {
                    (*peer == addr("127.0.0.1:5070")).then_some(bytes)
                } else {
                    None
                }
            })
            .unwrap();
        Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
    }
    #[test]
    fn opt_in_confirmation_and_first_successful_bye_are_once_only() {
        let mut disabled = engine(false);
        assert!(disabled.drain_dialog_events().is_none());
        assert!(!disabled.enable_dialog_events(0));
        let mut e = engine(false);
        assert!(e.enable_dialog_events(8));
        assert!(!e.enable_dialog_events(8));
        let (id, invite) = start(&mut e, "dialog-a", "UDP", 1);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        let provisional = response(&invite, 180, Some("sip:100@127.0.0.1:5070"));
        let tag = provisional
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        e.receive(provisional, addr("127.0.0.1:5070"), 2);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        let ok = response(&invite, 200, Some("sip:100@127.0.0.1:5070"));
        e.receive(ok.clone(), addr("127.0.0.1:5070"), 3);
        let start = e.drain_dialog_events().unwrap();
        assert!(!start.gap);
        assert_eq!(start.events.len(), 1);
        let confirmed = start.events[0];
        assert_eq!(confirmed.kind, Kind::Confirmed);
        assert_eq!(confirmed.transaction, id);
        assert_eq!(confirmed.at_ms, 3);
        assert_eq!(confirmed.confirmed_at_ms, 3);
        e.receive(ok.clone(), addr("127.0.0.1:5070"), 4);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        let snapshot = e.dialog_event_snapshot().unwrap();
        assert_eq!(snapshot.active.len(), 1);
        assert_eq!(snapshot.active[0].id, confirmed.id);
        let bye = request("BYE", "dialog-a", &tag, 2, "UDP");
        let sent_bye = forwarded(&e.receive(bye.clone(), addr("127.0.0.1:5061"), 5).actions);
        let success = response(&sent_bye, 200, None);
        e.receive(success.clone(), addr("127.0.0.1:5070"), 6);
        let ended = e.drain_dialog_events().unwrap();
        assert_eq!(ended.events.len(), 1);
        assert_eq!(ended.events[0].kind, Kind::Ended(EndReason::Bye));
        assert_eq!(ended.events[0].id, confirmed.id);
        assert_eq!(ended.events[0].at_ms, 6);
        assert_eq!(ended.events[0].confirmed_at_ms, 3);
        assert!(ended.events[0].revision > confirmed.revision);
        e.receive(success, addr("127.0.0.1:5070"), 7);
        e.receive(bye, addr("127.0.0.1:5061"), 8);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        assert!(e.dialog_event_snapshot().unwrap().active.is_empty());
        e.receive(ok, addr("127.0.0.1:5070"), 9);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        assert!(e.dialog_event_snapshot().unwrap().active.is_empty());
    }
    #[test]
    fn failed_or_early_invites_emit_nothing_and_cannot_enable_late() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(4));
        let (_, forwarded) = start(&mut e, "failed", "UDP", 0);
        e.receive(response(&forwarded, 180, None), addr("127.0.0.1:5070"), 1);
        e.receive(response(&forwarded, 486, None), addr("127.0.0.1:5070"), 2);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        let mut late = engine(false);
        let _ = start(&mut late, "late-enable", "UDP", 0);
        assert!(!late.enable_dialog_events(4));
    }
    #[test]
    fn rejected_bye_does_not_end_dialog_but_a_later_success_does() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(4));
        let (_, invite) = start(&mut e, "bye-failure", "UDP", 0);
        let ok = response(&invite, 200, Some("sip:100@127.0.0.1:5070"));
        let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
        e.receive(ok, addr("127.0.0.1:5070"), 1);
        let confirmed = e.drain_dialog_events().unwrap().events[0];
        let first = forwarded(
            &e.receive(
                request("BYE", "bye-failure", &tag, 2, "UDP"),
                addr("127.0.0.1:5061"),
                2,
            )
            .actions,
        );
        e.receive(response(&first, 486, None), addr("127.0.0.1:5070"), 3);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        assert_eq!(e.dialog_event_snapshot().unwrap().active.len(), 1);
        let retry = forwarded(
            &e.receive(
                request("BYE", "bye-failure", &tag, 3, "UDP"),
                addr("127.0.0.1:5061"),
                4,
            )
            .actions,
        );
        e.receive(response(&retry, 200, None), addr("127.0.0.1:5070"), 5);
        let ended = e.drain_dialog_events().unwrap();
        assert_eq!(ended.events.len(), 1);
        assert_eq!(ended.events[0].id, confirmed.id);
        assert_eq!(ended.events[0].transaction, confirmed.transaction);
        assert_eq!(ended.events[0].kind, Kind::Ended(EndReason::Bye));
    }
    #[test]
    fn expiry_and_exact_flow_disconnect_emit_once() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(8));
        let ep = Endpoint::Reliable {
            peer: addr("127.0.0.1:5061"),
            transport: ReliableTransport::Ws,
            id: FlowId::new(1).unwrap(),
        };
        assert!(e.bind_reliable_endpoint(ep));
        let (_, forwarded) = start(&mut e, "disconnected", "WS", 0);
        let ok = response(&forwarded, 200, Some("sip:100@127.0.0.1:5070"));
        e.receive(ok.clone(), addr("127.0.0.1:5070"), 1);
        let confirmed = e.drain_dialog_events().unwrap().events[0];
        let wrong = Endpoint::Reliable {
            peer: ep.peer(),
            transport: ReliableTransport::Ws,
            id: FlowId::new(2).unwrap(),
        };
        assert!(e.disconnect_dialog_endpoint(wrong, 2).is_none());
        assert!(
            e.disconnect_dialog_endpoint(Endpoint::Udp(addr("127.0.0.1:5061")), 2)
                .is_none()
        );
        assert!(e.disconnect_dialog_endpoint(ep, 2).unwrap().is_empty());
        let end = e.drain_dialog_events().unwrap();
        assert_eq!(end.events.len(), 1);
        assert_eq!(end.events[0].id, confirmed.id);
        assert_eq!(end.events[0].kind, Kind::Ended(EndReason::Disconnected));
        assert!(e.disconnect_dialog_endpoint(ep, 3).unwrap().is_empty());
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        e.receive(ok, addr("127.0.0.1:5070"), 4);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        let mut expiry = engine(false);
        assert!(expiry.enable_dialog_events(8));
        let (_, fwd) = start(&mut expiry, "expires", "UDP", 0);
        expiry.receive(
            response(&fwd, 200, Some("sip:100@127.0.0.1:5070")),
            addr("127.0.0.1:5070"),
            1,
        );
        let start = expiry.drain_dialog_events().unwrap().events[0];
        expiry.tick(3_600_001);
        let end = expiry.drain_dialog_events().unwrap();
        assert_eq!(end.events.len(), 1);
        assert_eq!(end.events[0].id, start.id);
        assert_eq!(end.events[0].kind, Kind::Ended(EndReason::Expired));
        expiry.tick(3_600_002);
        assert!(expiry.drain_dialog_events().unwrap().events.is_empty());
    }
    #[test]
    fn overflow_reports_gap_blocks_only_new_admissions_and_requires_current_snapshot() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(1));
        let (_, first) = start(&mut e, "gap-a", "UDP", 0);
        let (_, second) = start(&mut e, "gap-b", "UDP", 0);
        let (_, pending) = start(&mut e, "gap-pending", "UDP", 0);
        let ok_a = response(&first, 200, Some("sip:100@127.0.0.1:5070"));
        let tag = ok_a
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        assert_eq!(e.receive(ok_a, addr("127.0.0.1:5070"), 1).actions.len(), 1);
        assert_eq!(
            e.receive(
                response(&second, 200, Some("sip:100@127.0.0.1:5070")),
                addr("127.0.0.1:5070"),
                2
            )
            .actions
            .len(),
            1
        );
        let undrained = e.dialog_event_snapshot().unwrap();
        assert!(!e.acknowledge_dialog_event_gap(undrained.revision));
        let drain = e.drain_dialog_events().unwrap();
        assert!(drain.gap);
        assert_eq!(drain.events.len(), 1);
        let snapshot = e.dialog_event_snapshot().unwrap();
        assert!(snapshot.gap);
        assert!(snapshot.complete);
        assert_eq!(snapshot.active.len(), 2);
        let refused = e.receive(invite("gap-new", "UDP"), addr("127.0.0.1:5061"), 3);
        assert!(
            refused
                .actions
                .iter()
                .any(|action| if let Action::Send { bytes, .. } = action {
                    matches!(
                        Message::parse_datagram(bytes, &ParseLimits::default())
                            .unwrap()
                            .start_line(),
                        StartLine::Response { status: 503, .. }
                    )
                } else {
                    false
                })
        );
        assert_eq!(
            e.receive(
                request("ACK", "gap-a", &tag, 1, "UDP"),
                addr("127.0.0.1:5061"),
                4
            )
            .actions
            .len(),
            1
        );
        e.receive(response(&pending, 180, None), addr("127.0.0.1:5070"), 5);
        let cancelled = e.receive(
            invite("gap-pending", "UDP").derive_cancel().unwrap(),
            addr("127.0.0.1:5061"),
            6,
        );
        assert_eq!(cancelled.actions.len(), 2);
        let bye = forwarded(
            &e.receive(
                request("BYE", "gap-a", &tag, 2, "UDP"),
                addr("127.0.0.1:5061"),
                7,
            )
            .actions,
        );
        e.receive(response(&bye, 200, None), addr("127.0.0.1:5070"), 8);
        assert!(!e.acknowledge_dialog_event_gap(snapshot.revision));
        let after = e.dialog_event_snapshot().unwrap();
        assert_eq!(after.active.len(), 1);
        assert!(after.revision > snapshot.revision);
        assert!(e.acknowledge_dialog_event_gap(after.revision));
        assert!(!e.drain_dialog_events().unwrap().gap);
        assert!(
            e.receive(invite("after-recovery", "UDP"), addr("127.0.0.1:5061"), 9)
                .actions
                .iter()
                .any(|a| matches!(a, Action::Route { .. }))
        );
    }
    fn with_sdp(message: Message) -> Message {
        let body = "v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=test\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 1234 RTP/AVP 0\r\n";
        let raw = String::from_utf8(message.serialize()).unwrap().replace(
            "Content-Length: 0\r\n\r\n",
            &format!(
                "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        parse(&raw)
    }
    fn media_answer(e: &mut Engine, call: &str) -> (crate::MediaWork, Message) {
        let ingress = e.receive(with_sdp(invite(call, "UDP")), addr("127.0.0.1:5061"), 0);
        let (id, revision) = ingress
            .actions
            .iter()
            .find_map(|action| {
                if let Action::Route { id, revision, .. } = action {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let offer = e.complete_route(
            id,
            revision,
            RouteDecision::Relay {
                uri: "sip:100@pbx.invalid".into(),
            },
            1,
        );
        let [Action::Media(offer)] = offer.as_slice() else {
            panic!("media offer")
        };
        let body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=test\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\nm=audio 1234 RTP/AVP 0\r\n";
        let sent = e.complete_media(
            offer.id,
            offer.revision,
            offer.generation,
            MediaPhase::Offer,
            Ok(body.to_vec()),
            2,
        );
        let response = with_sdp(response(
            &forwarded(&sent),
            200,
            Some("sip:100@127.0.0.1:5070"),
        ));
        let out = e.receive(response.clone(), addr("127.0.0.1:5070"), 3);
        let [Action::Media(answer)] = out.actions.as_slice() else {
            panic!("media answer")
        };
        (answer.clone(), response)
    }
    #[test]
    fn media_confirmation_waits_for_successful_committed_answer() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(8));
        assert!(e.enable_media());
        let (answer, response) = media_answer(&mut e, "media-ok");
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        assert!(e.dialog_event_snapshot().unwrap().active.is_empty());
        let body = b"v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=test\r\nc=IN IP4 10.0.0.2\r\nt=0 0\r\nm=audio 1234 RTP/AVP 0\r\n";
        assert_eq!(
            e.complete_media(
                answer.id,
                answer.revision,
                answer.generation,
                MediaPhase::Answer,
                Ok(body.to_vec()),
                4
            )
            .len(),
            1
        );
        let events = e.drain_dialog_events().unwrap();
        assert_eq!(events.events.len(), 1);
        assert_eq!(events.events[0].kind, Kind::Confirmed);
        assert_eq!(events.events[0].at_ms, 4);
        e.receive(response, addr("127.0.0.1:5070"), 5);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
        let mut failed = engine(false);
        assert!(failed.enable_dialog_events(8));
        assert!(failed.enable_media());
        let (answer, _) = media_answer(&mut failed, "media-fail");
        failed.complete_media(
            answer.id,
            answer.revision,
            answer.generation,
            MediaPhase::Answer,
            Err(()),
            4,
        );
        assert!(failed.drain_dialog_events().unwrap().events.is_empty());
        assert!(failed.dialog_event_snapshot().unwrap().active.is_empty());
        failed.tick(3_600_004);
        assert!(failed.drain_dialog_events().unwrap().events.is_empty());
    }
    #[test]
    fn distinct_forked_successes_have_unique_dialog_ids_and_no_duplicate_event() {
        let mut e = engine(true);
        assert!(e.enable_dialog_events(8));
        let ingress = e.receive(invite("fork-events", "UDP"), addr("127.0.0.1:5061"), 0);
        let (id, revision) = ingress
            .actions
            .iter()
            .find_map(|action| {
                if let Action::Route { id, revision, .. } = action {
                    Some((*id, *revision))
                } else {
                    None
                }
            })
            .unwrap();
        let branches = e.complete_route(
            id,
            revision,
            RouteDecision::Fork {
                uri: "sip:100@pbx.invalid".into(),
                parallel: true,
            },
            1,
        );
        let branch_for = |peer| {
            let bytes = branches
                .iter()
                .find_map(|action| {
                    if let Action::Send { peer: p, bytes } = action {
                        (*p == peer).then_some(bytes)
                    } else {
                        None
                    }
                })
                .unwrap();
            Message::parse_datagram(bytes, &ParseLimits::default()).unwrap()
        };
        let first = branch_for(addr("127.0.0.1:5070"));
        let second = branch_for(addr("127.0.0.1:5080"));
        let a = response(&first, 200, Some("sip:100@127.0.0.1:5070"));
        let b = response(&second, 200, Some("sip:100@127.0.0.1:5080"));
        e.receive(a.clone(), addr("127.0.0.1:5070"), 2);
        e.receive(b, addr("127.0.0.1:5080"), 3);
        let events = e.drain_dialog_events().unwrap();
        assert!(!events.gap);
        assert_eq!(events.events.len(), 2);
        assert!(
            events
                .events
                .iter()
                .all(|event| event.kind == Kind::Confirmed)
        );
        assert_ne!(events.events[0].id, events.events[1].id);
        assert_ne!(events.events[0].transaction, events.events[1].transaction);
        assert_eq!(e.dialog_event_snapshot().unwrap().active.len(), 2);
        e.receive(a, addr("127.0.0.1:5070"), 4);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
    }
    #[test]
    fn distinct_success_tags_on_one_branch_are_distinct_dialogs() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(8));
        let (transaction, invite) = start(&mut e, "multi-tags", "UDP", 0);
        let first = response(&invite, 200, Some("sip:100@127.0.0.1:5070"));
        let tag = first.transaction_fields().unwrap().to_tag.unwrap();
        let alternate = String::from_utf8(first.serialize())
            .unwrap()
            .replace(&format!("tag={tag}"), "tag=alternate");
        let second = parse(&alternate);
        e.receive(first.clone(), addr("127.0.0.1:5070"), 1);
        e.receive(second, addr("127.0.0.1:5070"), 2);
        let events = e.drain_dialog_events().unwrap();
        assert_eq!(events.events.len(), 2);
        assert_ne!(events.events[0].id, events.events[1].id);
        assert!(
            events
                .events
                .iter()
                .all(|event| event.transaction == transaction)
        );
        e.receive(first, addr("127.0.0.1:5070"), 3);
        assert!(e.drain_dialog_events().unwrap().events.is_empty());
    }
    #[test]
    fn regressed_transition_clock_sets_gap_without_fabricating_event_time() {
        let mut e = engine(false);
        assert!(e.enable_dialog_events(4));
        let (_, invite) = start(&mut e, "clock", "UDP", 90);
        let ok = response(&invite, 200, Some("sip:100@127.0.0.1:5070"));
        let tag = ok.transaction_fields().unwrap().to_tag.unwrap().to_owned();
        e.receive(ok, addr("127.0.0.1:5070"), 100);
        assert_eq!(e.drain_dialog_events().unwrap().events[0].at_ms, 100);
        let bye = forwarded(
            &e.receive(
                request("BYE", "clock", &tag, 2, "UDP"),
                addr("127.0.0.1:5061"),
                101,
            )
            .actions,
        );
        e.receive(response(&bye, 200, None), addr("127.0.0.1:5070"), 99);
        let drain = e.drain_dialog_events().unwrap();
        assert!(drain.gap);
        assert!(drain.events.is_empty());
        let snapshot = e.dialog_event_snapshot().unwrap();
        assert!(snapshot.gap);
        assert!(snapshot.active.is_empty());
    }
    #[test]
    fn valid_untracked_late_success_makes_gap_irreversible_but_is_forwarded() {
        let mut e = engine(false);
        e.config.max_transactions = 1;
        assert!(e.enable_dialog_events(4));
        let (_, invite) = start(&mut e, "full-dialogs", "UDP", 0);
        let first = response(&invite, 200, Some("sip:100@127.0.0.1:5070"));
        let tag = first
            .transaction_fields()
            .unwrap()
            .to_tag
            .unwrap()
            .to_owned();
        let other = String::from_utf8(first.serialize())
            .unwrap()
            .replace(&format!("tag={tag}"), "tag=other");
        assert_eq!(e.receive(first, addr("127.0.0.1:5070"), 1).actions.len(), 1);
        assert_eq!(e.drain_dialog_events().unwrap().events.len(), 1);
        assert_eq!(
            e.receive(parse(&other), addr("127.0.0.1:5070"), 2)
                .actions
                .len(),
            1
        );
        let drain = e.drain_dialog_events().unwrap();
        assert!(drain.gap);
        assert!(drain.events.is_empty());
        let snapshot = e.dialog_event_snapshot().unwrap();
        assert!(!snapshot.complete);
        assert_eq!(snapshot.active.len(), 1);
        assert!(!e.acknowledge_dialog_event_gap(snapshot.revision));
        assert_eq!(
            e.receive(
                request("ACK", "full-dialogs", &tag, 1, "UDP"),
                addr("127.0.0.1:5061"),
                3
            )
            .actions
            .len(),
            1
        );
    }
}
