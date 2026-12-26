use ksip_registrar::{
    Binding, Changes, ContactUpdate, Error, Limits, RegisterError, Registrar, Registration,
};

const ALICE: &str = "sip:alice@sip.lab.invalid";
const BOB: &str = "sip:bob@sip.lab.invalid";
fn registry() -> Registrar {
    Registrar::new(Limits::default(), &[ALICE, BOB]).unwrap()
}
fn contact(uri: &str, expires: u32, q: u16) -> ContactUpdate {
    ContactUpdate {
        uri: uri.into(),
        expires,
        q,
        flow: None,
    }
}
fn request(aor: &str, id: &str, cseq: u32, updates: Changes) -> Registration {
    Registration {
        aor: aor.into(),
        call_id: id.into(),
        cseq,
        updates,
    }
}
fn apply(
    r: &mut Registrar,
    now: u64,
    id: &str,
    cseq: u32,
    items: Vec<ContactUpdate>,
) -> Result<Vec<Binding>, Error> {
    r.register(
        now,
        ALICE,
        request(ALICE, id, cseq, Changes::Contacts(items)),
    )
}
#[test]
fn replay_capacity_preflight_is_read_only_and_expires_per_aor() {
    let mut r = registry();
    for n in 0..16 {
        r.register(
            1,
            ALICE,
            request(ALICE, &format!("id-{n}"), 1, Changes::Wildcard),
        )
        .unwrap();
    }
    let new = request(ALICE, "new", 1, Changes::Wildcard);
    let existing = request(ALICE, "id-0", 1, Changes::Wildcard);
    assert_eq!(
        r.check_replay_capacity(300, ALICE, &new, []),
        Err(Error::LimitExceeded)
    );
    assert_eq!(r.check_replay_capacity(300, ALICE, &existing, []), Ok(()));
    assert_eq!(
        r.check_replay_capacity(300, BOB, &new, []),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        r.check_replay_capacity(300, BOB, &request(BOB, "new", 1, Changes::Wildcard), []),
        Ok(())
    );
    assert_eq!(r.check_replay_capacity(301, ALICE, &new, []), Ok(()));
    // Looking ahead must not advance the registrar clock or alter sequence history.
    assert_eq!(r.register(2, ALICE, existing), Err(Error::StaleSequence));
    assert_eq!(r.register(2, ALICE, new.clone()), Err(Error::LimitExceeded));
    assert!(r.register(301, ALICE, new).is_ok());
}
#[test]
fn expiry_order_update_and_contact_removal() {
    let mut r = registry();
    let mut first = contact("sip:a@127.0.0.1:5060;transport=udp", 30, 500);
    first.flow = Some("udp:1".into());
    let second = contact("sip:b@127.0.0.1:5061;transport=ws", 10, 900);
    let got = apply(&mut r, 100, "call-1", 1, vec![first.clone(), second]).unwrap();
    assert_eq!(got.iter().map(|b| b.q).collect::<Vec<_>>(), [900, 500]);
    assert_eq!(got[1].flow.as_deref(), Some("udp:1"));
    assert_eq!(r.lookup(110, ALICE).unwrap().len(), 1);
    first.q = 1000;
    first.expires = 20;
    assert_eq!(
        apply(&mut r, 111, "call-1", 2, vec![first.clone()]).unwrap()[0].expires_at,
        131
    );
    first.expires = 0;
    assert!(
        apply(&mut r, 112, "call-1", 3, vec![first])
            .unwrap()
            .is_empty()
    );
    assert!(r.lookup(112, BOB).unwrap().is_empty());
}
#[test]
fn wildcard_and_sequence_are_atomic_and_isolated() {
    let mut r = registry();
    let c = contact("sip:alice@192.0.2.1:5060", 100, 500);
    apply(&mut r, 1, "same", 10, vec![c.clone()]).unwrap();
    assert_eq!(
        apply(&mut r, 2, "same", 10, vec![c.clone()]),
        Err(Error::StaleSequence)
    );
    assert_eq!(
        apply(&mut r, 2, "same", 9, vec![c.clone()]),
        Err(Error::StaleSequence)
    );
    // A query does not consume a new sequence or reject an old one.
    assert_eq!(apply(&mut r, 2, "same", 1, vec![]).unwrap().len(), 1);
    assert!(
        r.register(3, ALICE, request(ALICE, "same", 11, Changes::Wildcard))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        apply(&mut r, 4, "same", 10, vec![c.clone()]),
        Err(Error::StaleSequence)
    );
    assert_eq!(apply(&mut r, 4, "new-call", 1, vec![c]).unwrap().len(), 1);
    assert!(r.lookup(4, BOB).unwrap().is_empty());
}
#[test]
fn denies_wrong_unknown_or_malformed_identities() {
    let mut r = registry();
    let req = request(ALICE, "call", 1, Changes::Wildcard);
    assert_eq!(r.register(1, BOB, req), Err(Error::Unauthorized));
    assert_eq!(
        r.register(
            1,
            "sip:mallory@sip.lab.invalid",
            request("sip:mallory@sip.lab.invalid", "c", 1, Changes::Wildcard)
        ),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        r.lookup(1, "sip:mallory@sip.lab.invalid"),
        Err(Error::InvalidIdentity)
    );
    assert!(Registrar::new(Limits::default(), &[ALICE, ALICE]).is_err());
}
#[test]
fn invalid_batch_and_capacity_never_partially_commit() {
    let limits = Limits {
        max_contacts_per_aor: 1,
        max_updates: 2,
        max_call_ids_per_aor: 1,
        ..Limits::default()
    };
    let mut r = Registrar::new(limits, &[ALICE]).unwrap();
    let c = contact("sip:a@192.0.2.1", 30, 500);
    apply(&mut r, 1, "one", 1, vec![c.clone()]).unwrap();
    let bad = contact("sip:b@192.0.2.2", 30, 1001);
    assert_eq!(
        apply(&mut r, 2, "one", 2, vec![contact(&c.uri, 0, 500), bad]),
        Err(Error::InvalidRequest)
    );
    assert_eq!(r.lookup(2, ALICE).unwrap()[0].uri, c.uri);
    assert_eq!(
        apply(
            &mut r,
            3,
            "one",
            2,
            vec![contact("sip:b@192.0.2.2", 30, 500)]
        ),
        Err(Error::LimitExceeded)
    );
    assert_eq!(
        apply(&mut r, 3, "two", 1, vec![c.clone()]),
        Err(Error::LimitExceeded)
    );
    assert!(
        apply(&mut r, 3, "one", 2, vec![contact(&c.uri, 0, 0)])
            .unwrap()
            .is_empty()
    );
}
#[test]
fn rejects_duplicate_headers_bad_inputs_and_time_regression() {
    let mut r = registry();
    let c = contact("sip:a@host", 1, 500);
    assert_eq!(
        apply(&mut r, 5, "x", 1, vec![c.clone(), c.clone()]),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        apply(&mut r, 5, "x", 1, vec![contact("sip:a@host\r\nX:y", 1, 0)]),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        apply(&mut r, 5, "x", 1, vec![contact("sip:a@host", 3601, 0)]),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        apply(&mut r, u64::MAX, "x", 1, vec![c.clone()]),
        Err(Error::TimeOverflow)
    );
    assert_eq!(apply(&mut r, 5, "x", 1, vec![c]).unwrap().len(), 1);
    assert_eq!(r.lookup(4, ALICE), Err(Error::ClockRegression));
    assert!(r.lookup(6, ALICE).unwrap().is_empty());
    assert_eq!(
        apply(&mut r, 7, "x", 1, vec![contact("sip:a@host", 1, 0)]),
        Err(Error::StaleSequence)
    );
}

#[test]
fn sequence_history_reclaims_after_bounded_replay_window() {
    let limits = Limits {
        max_call_ids_per_aor: 1,
        replay_window_seconds: 5,
        ..Limits::default()
    };
    let mut r = Registrar::new(limits, &[ALICE]).unwrap();
    apply(&mut r, 0, "one", 4, vec![contact("sip:a@host", 10, 1000)]).unwrap();
    assert_eq!(
        apply(&mut r, 14, "two", 1, vec![contact("sip:b@host", 10, 500)]),
        Err(Error::LimitExceeded)
    );
    assert_eq!(
        apply(&mut r, 14, "one", 4, vec![contact("sip:a@host", 1, 1000)]),
        Err(Error::StaleSequence)
    );
    assert!(apply(&mut r, 15, "two", 1, vec![contact("sip:b@host", 10, 500)]).is_ok());
}
#[test]
fn rejects_unsafe_contact_uri_syntax() {
    let mut r = registry();
    for uri in [
        "sip:a@host<bad>",
        "sip:a@host\"",
        "sip:a@host;=x",
        "sip:a@host;transport=",
        "sip:a@host%zz",
        "sip:a@host?x=y",
    ] {
        assert_eq!(
            apply(&mut r, 0, "one", 1, vec![contact(uri, 10, 500)]),
            Err(Error::InvalidRequest),
            "{uri}"
        );
    }
}

#[test]
fn failed_response_preparation_does_not_commit_or_advance_time() {
    let mut r = registry();
    let req = request(
        ALICE,
        "staged",
        1,
        Changes::Contacts(vec![contact("sip:a@host", 30, 500)]),
    );
    let result: Result<(), _> = r.register_with(100, ALICE, req.clone(), |_| {
        Err("response allocation failed")
    });
    assert_eq!(
        result,
        Err(RegisterError::Prepare("response allocation failed"))
    );
    assert!(r.lookup(50, ALICE).unwrap().is_empty());
    let result: Result<usize, RegisterError<()>> =
        r.register_with(100, ALICE, req, |b| Ok(b.len()));
    assert_eq!(result, Ok(1));
    assert_eq!(r.lookup(100, ALICE).unwrap().len(), 1);
}

#[test]
fn committed_snapshot_filters_and_invalidates_flow() {
    use ksip_registrar::ContactMetadata;
    use std::{collections::BTreeMap, num::NonZeroU64};
    let mut r = registry();
    let id = NonZeroU64::new(42).unwrap();
    let mut a = contact("sip:a@host", 10, 500);
    a.flow = Some("42".into());
    let b = contact("sip:b@host", 20, 900);
    let metadata = BTreeMap::from([(
        a.uri.clone(),
        ContactMetadata {
            flow_id: Some(id),
            received: Some("192.0.2.1:5060".parse().unwrap()),
            path: vec!["sip:edge@host;transport=tcp".into()],
            outbound_instance: Some("device-1".into()),
            outbound_reg_id: Some(1),
            methods: vec!["INVITE".into()],
        },
    )]);
    let (_, event) = r
        .register_with_metadata(
            1,
            ALICE,
            request(ALICE, "call", 1, Changes::Contacts(vec![a, b])),
            metadata,
            |v| Ok::<_, ()>(v.len()),
        )
        .unwrap();
    let event = event.unwrap();
    let invite = r.recheck(1, ALICE, event.revision, Some("INVITE")).unwrap();
    assert_eq!(invite.bindings.len(), 2);
    assert_eq!(invite.bindings[0].binding.q, 900);
    assert_eq!(
        r.snapshot(1, ALICE, Some("MESSAGE"))
            .unwrap()
            .bindings
            .len(),
        1
    );
    assert_eq!(
        r.recheck(11, ALICE, event.revision, Some("INVITE"))
            .unwrap()
            .bindings
            .len(),
        1
    );
    let events = r.invalidate_flow(11, id).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        r.recheck(11, ALICE, event.revision, None),
        Err(Error::StaleRevision)
    );
    assert!(r.invalidate_flow(11, id).unwrap().is_empty());
}

#[test]
fn metadata_and_response_failures_are_atomic() {
    use ksip_registrar::ContactMetadata;
    use std::{collections::BTreeMap, num::NonZeroU64};
    let mut r = registry();
    let mut a = contact("sip:a@host", 10, 500);
    a.flow = Some("42".into());
    let req = request(ALICE, "call", 1, Changes::Contacts(vec![a.clone()]));
    let invalid = ContactMetadata {
        flow_id: NonZeroU64::new(43),
        path: vec!["sip:evil@host\r\nX:y".into()],
        ..Default::default()
    };
    assert!(matches!(
        r.register_with_metadata(
            1,
            ALICE,
            req.clone(),
            BTreeMap::from([(a.uri.clone(), invalid)]),
            |_| Ok::<_, ()>(())
        ),
        Err(RegisterError::Registrar(Error::InvalidRequest))
    ));
    assert!(matches!(
        r.register_with_metadata(1, ALICE, req.clone(), BTreeMap::new(), |_| Err::<(), _>(
            "no response"
        )),
        Err(RegisterError::Prepare("no response"))
    ));
    assert_eq!(r.snapshot(1, ALICE, None).unwrap().revision, 0);
    assert!(
        r.register_with_metadata(1, ALICE, req, BTreeMap::new(), |_| Ok::<_, ()>(()))
            .is_ok()
    );
}

#[test]
fn refreshed_contact_replaces_metadata_and_legacy_updates_advance_revision() {
    use ksip_registrar::ContactMetadata;
    use std::{collections::BTreeMap, num::NonZeroU64};
    let mut r = registry();
    let id = NonZeroU64::new(42).unwrap();
    let mut a = contact("sip:a@host", 10, 500);
    a.flow = Some("42".into());
    let meta = ContactMetadata {
        flow_id: Some(id),
        methods: vec!["INVITE".into()],
        ..Default::default()
    };
    let (_, event) = r
        .register_with_metadata(
            1,
            ALICE,
            request(ALICE, "call", 1, Changes::Contacts(vec![a.clone()])),
            BTreeMap::from([(a.uri.clone(), meta)]),
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
    let revision = event.unwrap().revision;
    assert!(
        r.snapshot(1, ALICE, Some("invite"))
            .unwrap()
            .bindings
            .is_empty()
    );
    a.flow = None;
    apply(&mut r, 2, "call", 2, vec![a]).unwrap();
    assert_eq!(
        r.recheck(2, ALICE, revision, None),
        Err(Error::StaleRevision)
    );
    assert_eq!(
        r.snapshot(2, ALICE, Some("MESSAGE"))
            .unwrap()
            .bindings
            .len(),
        1
    );
    assert!(r.invalidate_flow(2, id).unwrap().is_empty());
}
