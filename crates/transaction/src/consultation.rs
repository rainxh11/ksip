//! The marker constrains a trusted relay. It never supplies an address or
//! authorizes routing. Only a confirmed dialog can supply a peer.
use super::{Action, Dialog, Engine, Message, SocketAddr, Transaction, TransactionId, flow};

pub(super) enum Binding {
    Ordinary,
    Malformed,
    Missing,
    // Internal IDs are never reused, even when Call-IDs are recycled.
    Original(TransactionId),
    // Remember the first accepted tag until the transaction expires. A
    // retransmitted 2xx must still be forwarded after BYE without reopening it.
    Confirmed(Box<str>),
}

const MISSING: (u16, &str) = (481, "Call/Transaction Does Not Exist");

fn original<'a>(
    dialogs: &'a [Dialog],
    call: &str,
    user: &str,
    peer: SocketAddr,
    generation: u64,
    now: u64,
) -> Option<&'a Dialog> {
    let mut matches = dialogs.iter().filter(|d| {
        d.call_id == call
            && d.dispatch_user.as_deref() == Some(user)
            && d.caller_endpoint == flow::Endpoint::Udp(peer)
            && d.peer_endpoint == flow::Endpoint::Udp(d.peer)
            && d.generation == generation
            && now < d.expires
    });
    let d = matches.next()?;
    (!d.terminating() && matches.next().is_none()).then_some(d)
}

impl Engine {
    /// Called only at startup for the fixed two-peer UDP dispatcher.
    pub fn enable_consultation_affinity(&mut self) -> bool {
        if !self.transactions.is_empty()
            || !self.dialogs.is_empty()
            || self.config.trusted_ingress.is_none()
            || self.config.upstream.is_none()
            || self.config.alternate.is_none()
            || self.config.upstream == self.config.alternate
            || self.serial_failure_retry
            || self.media_enabled
            || self.cluster_hop.is_some()
            || self.registered_web.is_some()
            || !self.reliable_endpoints.is_empty()
        {
            return false;
        }
        self.consultation_affinity = true;
        true
    }

    pub(super) fn bind_consultation(
        &self,
        message: &mut Message,
        peer: SocketAddr,
        generation: u64,
        now: u64,
    ) -> Binding {
        let call = match message.take_consultation() {
            Ok(None) => return Binding::Ordinary,
            Ok(Some(call)) => call,
            Err(_) => return Binding::Malformed,
        };
        if message.header_values("call-id").next() == Some(&call) {
            return Binding::Malformed;
        }
        let Some(user) = message.local_from_user(&self.config.domain) else {
            return Binding::Missing;
        };
        original(&self.dialogs, &call, user, peer, generation, now)
            .map_or(Binding::Missing, |d| Binding::Original(d.media_id))
    }

    /// Run only after policy proposes a relay. Err contains the local final
    /// response, or no actions for a stale completion. Never fall back on Err.
    pub fn dispatch_target(
        &mut self,
        id: TransactionId,
        revision: u64,
        now: u64,
    ) -> Result<Option<SocketAddr>, Vec<Action>> {
        if !self.consultation_affinity {
            return Ok(None);
        }
        let Some(tx) = self.transactions.iter_mut().rev().find(|tx| {
            tx.id == id
                && tx.revision == revision
                && tx.forwarded.is_none()
                && tx.last_status.is_none()
                && !tx.cancel_pending
                && !tx.reserved
                && tx.operation_deadline.is_none()
                && now < tx.deadline
                && Some(tx.source) == self.config.trusted_ingress
                && tx.admission.is_none()
        }) else {
            return Err(Vec::new());
        };
        tx.consultation_target(&self.dialogs, now)
            .map_err(|(code, reason)| tx.route_reply(code, reason, now))
    }
}

impl Transaction {
    pub(super) fn consultation_target(
        &self,
        dialogs: &[Dialog],
        now: u64,
    ) -> Result<Option<SocketAddr>, (u16, &'static str)> {
        let id = match self.consultation {
            Binding::Ordinary => return Ok(None),
            Binding::Malformed => return Err((400, "Bad Request")),
            Binding::Missing | Binding::Confirmed(_) => return Err(MISSING),
            Binding::Original(id) => id,
        };
        let d = dialogs.iter().find(|d| d.media_id == id).ok_or(MISSING)?;
        let user = d.dispatch_user.as_deref().ok_or(MISSING)?;
        let current = original(dialogs, &d.call_id, user, self.source, self.generation, now)
            .filter(|current| current.media_id == id)
            .ok_or(MISSING)?;
        Ok(Some(current.peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, ParseLimits, RouteDecision};

    fn addr(port: u16) -> SocketAddr {
        ([127, 0, 0, 1], port).into()
    }
    fn parse(wire: &str) -> Message {
        Message::parse_datagram(wire.as_bytes(), &ParseLimits::default()).unwrap()
    }
    fn invite(call: &str, extra: &str) -> Message {
        parse(&format!(
            "INVITE sip:100@lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-{call}\r\nFrom: Alice <sip:alice@LAB.invalid>;tag=alice\r\nTo: <sip:100@lab.invalid>\r\nCall-ID: {call}\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@127.0.0.1:5061>\r\n{extra}Max-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        ))
    }
    fn pending(e: &mut Engine, request: Message, now: u64) -> TransactionId {
        let actions = e.receive(request, addr(5061), now).actions;
        let Some(Action::Route { id, message, .. }) = actions.last() else {
            panic!()
        };
        assert!(message.header_values("X-Consultation-Of").next().is_none());
        *id
    }
    fn relay() -> RouteDecision {
        RouteDecision::Relay {
            uri: "sip:100@pbx.invalid".into(),
        }
    }
    fn setup() -> Engine {
        confirmed().0
    }
    fn confirmed() -> (Engine, Message) {
        let mut e = Engine::new(Config {
            advertised: addr(5060),
            trusted_ingress: addr(5061),
            upstream: addr(5070),
            alternate: Some(addr(5071)),
            domain: "lab.invalid".into(),
            target_domain: "pbx.invalid".into(),
            max_transactions: 16,
        });
        assert!(e.enable_consultation_affinity());
        assert!(!e.enable_serial_failure_retry());
        let first = pending(&mut e, invite("first", ""), 0);
        assert_eq!(e.dispatch_target(first, 1, 1).unwrap(), None);
        assert!(e.select_dispatch_destination(first, 1, addr(5071), 1));
        let sent = e.complete_route(first, 1, relay(), 1);
        let [Action::Send { bytes, .. }] = sent.as_slice() else {
            panic!()
        };
        let request = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        let reply = String::from_utf8(request.local_response(200, "OK").unwrap())
            .unwrap()
            .replace(
                "Content-Length:",
                "Contact: <sip:100@127.0.0.1:5071>\r\nContent-Length:",
            );
        let response = parse(&reply);
        e.receive(response.clone(), addr(5071), 2);
        assert_eq!(e.dialogs.len(), 1);
        (e, response)
    }
    fn consult() -> Message {
        invite("next", "x-consultation-of: first\r\n")
    }
    fn check_reply(actions: &[Action], code: u16) {
        assert!(
            matches!(actions, [Action::Send { peer, bytes }] if *peer == addr(5061)
            && bytes.starts_with(format!("SIP/2.0 {code} ").as_bytes()))
        );
    }

    #[test]
    fn original_outlives_transaction_and_cannot_be_redirected() {
        let mut e = setup();
        e.tick(40_000);
        assert!(e.transactions.is_empty());
        let id = pending(&mut e, consult(), 40_000);
        assert_eq!(e.dispatch_target(id, 1, 40_001).unwrap(), Some(addr(5071)));
        assert!(e.select_dispatch_destination(id, 1, addr(5070), 40_002));
        check_reply(&e.complete_route(id, 1, relay(), 40_002), 503);
        check_reply(&e.receive(consult(), addr(5061), 40_003).actions, 503);
    }

    #[test]
    fn replayed_success_after_bye_cannot_restore_consultation_authority() {
        let (mut e, response) = confirmed();
        let tag = response.transaction_fields().unwrap().to_tag.unwrap();
        let bye = parse(&format!(
            "BYE sip:100@127.0.0.1:5071 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5061;branch=z9hG4bK-bye\r\nFrom: <sip:alice@lab.invalid>;tag=alice\r\nTo: <sip:100@lab.invalid>;tag={tag}\r\nCall-ID: first\r\nCSeq: 2 BYE\r\nMax-Forwards: 70\r\nRoute: <sip:127.0.0.1:5060;lr>\r\nContent-Length: 0\r\n\r\n"
        ));
        let out = e.receive(bye, addr(5061), 3);
        let [Action::Send { peer, bytes }] = out.actions.as_slice() else {
            panic!()
        };
        assert_eq!(*peer, addr(5071));
        let request = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        let ok = request.local_response(200, "OK").unwrap();
        e.receive(
            Message::parse_datagram(&ok, &ParseLimits::default()).unwrap(),
            *peer,
            4,
        );
        assert!(e.dialogs.is_empty());
        check_reply(&e.receive(response, *peer, 5).actions, 200);
        assert!(e.dialogs.is_empty());
        let id = pending(&mut e, consult(), 6);
        check_reply(&e.dispatch_target(id, 1, 7).unwrap_err(), 481);
    }

    #[test]
    fn distinct_accepted_tag_revokes_affinity_even_at_dialog_capacity() {
        for full in [false, true] {
            let (mut e, response) = confirmed();
            let id = pending(&mut e, consult(), 3);
            let tag = response.transaction_fields().unwrap().to_tag.unwrap();
            let wire = String::from_utf8(response.serialize())
                .unwrap()
                .replace(&format!(";tag={tag}"), ";tag=other-accepted");
            if full {
                e.config.max_transactions = 1;
            }
            check_reply(&e.receive(parse(&wire), addr(5071), 4).actions, 200);
            check_reply(&e.dispatch_target(id, 1, 5).unwrap_err(), 481);
        }
    }

    #[test]
    fn forwarded_consultation_strips_marker_and_reuses_exact_branch() {
        let mut e = setup();
        let id = pending(&mut e, consult(), 3);
        assert!(e.select_dispatch_destination(id, 1, addr(5071), 4));
        let out = e.complete_route(id, 1, relay(), 4);
        let [Action::Send { peer, bytes }] = out.as_slice() else {
            panic!()
        };
        assert_eq!(*peer, addr(5071));
        let request = Message::parse_datagram(bytes, &ParseLimits::default()).unwrap();
        assert!(request.header_values("X-Consultation-Of").next().is_none());
        check_reply(&e.receive(consult(), addr(5061), 5).actions, 100);
        assert!(
            matches!(e.tick(504).as_slice(), [Action::Send{peer: retry, bytes: wire}] if retry == peer && wire == bytes)
        );
    }

    #[test]
    fn recheck_pending_original_before_send() {
        for case in [
            "expires",
            "bye",
            "reused",
            "ambiguous",
            "generation",
            "endpoint",
        ] {
            let mut e = setup();
            let id = pending(&mut e, consult(), 3);
            assert_eq!(e.dispatch_target(id, 1, 4).unwrap(), Some(addr(5071)));
            match case {
                "expires" => e.dialogs[0].expires = 5,
                "bye" => e.dialogs[0].callee_bye = Some(TransactionId(20)),
                "reused" => e.dialogs[0].media_id = TransactionId(99),
                "ambiguous" => e.dialogs.push(e.dialogs[0].clone()),
                "generation" => e.dialogs[0].generation += 1,
                "endpoint" => e.dialogs[0].caller_endpoint = flow::Endpoint::Udp(addr(5080)),
                _ => unreachable!(),
            }
            assert!(e.select_dispatch_destination(id, 1, addr(5071), 5));
            check_reply(&e.complete_route(id, 1, relay(), 5), 481);
        }
    }

    #[test]
    fn malformed_or_unknown_marker_cannot_authorize_relay() {
        let mut e = setup();
        for (i, (value, status)) in [
            ("bad value", 400),
            ("first,second", 400),
            ("first\r\nX-Consultation-Of: first", 400),
            ("absent", 481),
            ("FIRST", 481),
            ("case5", 400),
            (&"x".repeat(201), 400),
        ]
        .iter()
        .enumerate()
        {
            let request = invite(
                &format!("case{i}"),
                &format!("X-Consultation-Of: {value}\r\n"),
            );
            let id = pending(&mut e, request.clone(), 3);
            check_reply(&e.dispatch_target(id, 1, 4).unwrap_err(), *status);
            assert!(e.complete_route(id, 1, relay(), 4).is_empty());
            check_reply(&e.receive(request, addr(5061), 5).actions, *status);
        }
    }

    #[test]
    fn cancel_and_policy_denial_win_over_consultation() {
        let mut e = setup();
        let id = pending(&mut e, consult(), 3);
        let cancel = String::from_utf8(consult().serialize())
            .unwrap()
            .replace("INVITE", "CANCEL");
        let actions = e.receive(parse(&cancel), addr(5061), 4).actions;
        check_reply(&actions[..1], 200);
        check_reply(&actions[1..], 487);
        assert!(e.dispatch_target(id, 1, 5).unwrap_err().is_empty());
        assert!(e.complete_route(id, 1, relay(), 5).is_empty());
        let id = pending(
            &mut e,
            invite("denied", "X-Consultation-Of: missing\r\n"),
            6,
        );
        check_reply(
            &e.complete_route(
                id,
                1,
                RouteDecision::Reply {
                    status: 403,
                    reason: "Forbidden".into(),
                },
                7,
            ),
            403,
        );
    }
}
