use super::*;

fn engine_with_transaction() -> Engine {
    let addr = |s: &str| s.parse().unwrap();
    let mut engine = Engine::new(Config {
        advertised: addr("127.0.0.1:5060"),
        trusted_ingress: addr("127.0.0.1:5061"),
        upstream: addr("127.0.0.1:5070"),
        alternate: None,
        domain: "sip.lab.invalid".into(),
        target_domain: "asterisk-a.invalid".into(),
        max_transactions: 8,
    });
    let message = Message::parse_datagram(
        b"INVITE sip:100@sip.lab.invalid SIP/2.0\r\nVia: SIP/2.0/UDP client.invalid:5061;branch=z9hG4bK-test\r\nFrom: <sip:a@client.invalid>;tag=caller\r\nTo: <sip:100@sip.lab.invalid>\r\nCall-ID: timer-scan\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:a@client.invalid>\r\nContent-Length: 0\r\n\r\n",
        &ParseLimits::default(),
    )
    .unwrap();
    engine.receive(message, addr("127.0.0.1:5061"), 0);
    assert_eq!(engine.transactions.len(), 1);
    engine
}

fn assert_matches_minimum(engine: &Engine) {
    let deadline = engine.next_deadline();
    for now in [0, 99, 100, 101, 999, 1000, u64::MAX] {
        assert_eq!(
            engine.has_due_timer(now),
            deadline.is_some_and(|deadline| deadline <= now),
            "now={now}, deadline={deadline:?}"
        );
    }
}

#[test]
fn due_scan_matches_minimum_for_transaction_timer_sources_and_filters() {
    for source in 0..10 {
        let mut engine = engine_with_transaction();
        let tx = &mut engine.transactions[0];
        tx.deadline = 1000;
        tx.retransmit = None;
        tx.server_retransmit = None;
        match source {
            0 => tx.deadline = 100,
            1 => tx.cancel_invite_deadline = Some(100),
            2 => tx.retransmit = Some(100),
            3 => tx.cancel_retransmit = Some(100),
            4 => {
                tx.cancel_retransmit = Some(1000);
                tx.cancel_deadline = Some(100);
            }
            5 => tx.server_retransmit = Some(100),
            6 => tx.operation_deadline = Some(100),
            7 => {
                tx.media_pending = Some(PendingMedia {
                    phase: MediaPhase::Offer,
                    message: tx.original.clone(),
                    peer: tx.source,
                    deadline: 100,
                });
            }
            8 => tx.media_cleanup_at = Some(100),
            9 => {
                tx.cancel_invite_deadline = Some(100);
                tx.cancel_deadline = Some(100);
                tx.last_status = Some(200);
            }
            _ => unreachable!(),
        }
        assert_matches_minimum(&engine);
        engine.transactions[0].reserved = true;
        assert_matches_minimum(&engine);
    }
}

#[test]
fn due_scan_tracks_timer_changes_without_stale_cache() {
    let mut engine = engine_with_transaction();
    assert_matches_minimum(&engine);
    engine.transactions[0].operation_deadline = Some(100);
    assert_matches_minimum(&engine);
    assert!(!engine.has_due_timer(99));
    assert!(engine.has_due_timer(100));
    engine.transactions[0].operation_deadline = None;
    assert!(!engine.has_due_timer(100));
    engine.transactions.clear();
    assert_matches_minimum(&engine);
}

#[test]
fn moving_slots_preserves_the_summary_and_mutation_rechecks_the_key_and_deadline() {
    let mut engine = engine_with_transaction();
    let mut other = engine_with_transaction();
    let slot = &mut other.transactions[0];
    slot.deadline = 500;
    let old = slot::fingerprint(&slot.key.call_id);
    assert!(slot.may_match(old));
    assert!(!slot.due(499));
    engine.transactions.append(&mut other.transactions);
    engine.transactions.remove(0);
    let moved = &mut engine.transactions[0];
    moved.key.call_id = "changed".into();
    moved.deadline = 100;
    assert!(moved.due(100));
    assert!(moved.may_match(slot::fingerprint("changed")));
    assert!(!moved.may_match(old));
    assert_matches_minimum(&engine);
}
