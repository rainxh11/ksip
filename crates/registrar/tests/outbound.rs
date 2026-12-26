use ksip_registrar::{
    Changes, ContactMetadata, ContactUpdate, Error, Limits, RegisterError, Registrar, Registration,
};
use std::{collections::BTreeMap, num::NonZeroU64};

const AOR: &str = "sip:alice@example.test";
const URI: &str = "sip:alice@client.test;transport=ws";

fn request(uri: &str, cseq: u32, flow: u64, expires: u32) -> Registration {
    Registration {
        aor: AOR.into(),
        call_id: "call".into(),
        cseq,
        updates: Changes::Contacts(vec![ContactUpdate {
            uri: uri.into(),
            expires,
            q: 1000,
            flow: Some(flow.to_string()),
        }]),
    }
}

fn metadata(uri: &str, flow: u64, reg_id: u32) -> BTreeMap<String, ContactMetadata> {
    BTreeMap::from([(
        uri.into(),
        ContactMetadata {
            flow_id: NonZeroU64::new(flow),
            outbound_instance: Some("urn:uuid:device".into()),
            outbound_reg_id: Some(reg_id),
            ..Default::default()
        },
    )])
}

fn apply(r: &mut Registrar, uri: &str, cseq: u32, flow: u64, reg_id: u32, expires: u32) {
    r.register_flow_with_metadata(
        1,
        AOR,
        request(uri, cseq, flow, expires),
        metadata(uri, flow, reg_id),
        |bindings| Ok::<_, ()>(bindings.to_vec()),
    )
    .unwrap();
}

#[test]
fn same_uri_has_independent_outbound_and_legacy_identities() {
    let mut r = Registrar::new(Limits::default(), &[AOR]).unwrap();
    r.register(
        1,
        AOR,
        Registration {
            aor: AOR.into(),
            call_id: "legacy".into(),
            cseq: 1,
            updates: Changes::Contacts(vec![ContactUpdate {
                uri: URI.into(),
                expires: 60,
                q: 500,
                flow: None,
            }]),
        },
    )
    .unwrap();
    apply(&mut r, URI, 1, 1, 1, 60);
    apply(&mut r, URI, 2, 2, 2, 60);
    let snapshot = r.snapshot(1, AOR, None).unwrap();
    assert_eq!(snapshot.bindings.len(), 3);
    assert!(snapshot.bindings.iter().all(|b| b.binding.uri == URI));
    assert_eq!(
        snapshot
            .bindings
            .iter()
            .filter_map(|b| b.metadata.outbound_reg_id)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    apply(&mut r, URI, 3, 1, 1, 0);
    let snapshot = r.snapshot(1, AOR, None).unwrap();
    assert_eq!(snapshot.bindings.len(), 2);
    assert!(
        snapshot
            .bindings
            .iter()
            .any(|b| b.metadata.outbound_reg_id == Some(2))
    );
    assert!(snapshot.bindings.iter().any(|b| b.binding.flow.is_none()));
}

#[test]
fn replace_tuple_at_limit_and_ignore_old_flow_close() {
    let limits = Limits {
        max_contacts_per_aor: 1,
        ..Default::default()
    };
    let mut r = Registrar::new(limits, &[AOR]).unwrap();
    apply(&mut r, URI, 1, 1, 1, 60);
    let changed = "sip:alice@new.test;transport=ws";
    apply(&mut r, changed, 2, 2, 1, 60);
    assert!(
        r.invalidate_flow(1, NonZeroU64::new(1).unwrap())
            .unwrap()
            .is_empty()
    );
    let snapshot = r.snapshot(1, AOR, None).unwrap();
    assert_eq!(snapshot.bindings.len(), 1);
    assert_eq!(snapshot.bindings[0].binding.uri, changed);
    assert_eq!(snapshot.bindings[0].metadata.flow_id, NonZeroU64::new(2));
    assert_eq!(
        r.invalidate_flow(1, NonZeroU64::new(2).unwrap())
            .unwrap()
            .len(),
        1
    );
    assert!(r.snapshot(1, AOR, None).unwrap().bindings.is_empty());
}

#[test]
fn failed_prepare_and_stale_sequence_do_not_publish() {
    let mut r = Registrar::new(Limits::default(), &[AOR]).unwrap();
    apply(&mut r, URI, 1, 1, 1, 60);
    let before = r.snapshot(1, AOR, None).unwrap();
    let failure =
        r.register_flow_with_metadata(1, AOR, request(URI, 2, 2, 60), metadata(URI, 2, 1), |_| {
            Err::<(), _>("prepare failed")
        });
    assert_eq!(failure, Err(RegisterError::Prepare("prepare failed")));
    assert_eq!(r.snapshot(1, AOR, None).unwrap(), before);
    let stale =
        r.register_flow_with_metadata(1, AOR, request(URI, 1, 2, 60), metadata(URI, 2, 1), |_| {
            Ok::<_, ()>(())
        });
    assert_eq!(stale, Err(RegisterError::Registrar(Error::StaleSequence)));
    assert_eq!(r.snapshot(1, AOR, None).unwrap(), before);
    apply(&mut r, URI, 2, 2, 1, 60);
}

#[test]
fn rejects_forged_principal_and_invalid_flow_metadata() {
    let mut r = Registrar::new(Limits::default(), &[AOR]).unwrap();
    let unauthorized = r.register_flow_with_metadata(
        1,
        "sip:mallory@example.test",
        request(URI, 1, 1, 60),
        metadata(URI, 1, 1),
        |_| Ok::<_, ()>(()),
    );
    assert_eq!(
        unauthorized,
        Err(RegisterError::Registrar(Error::Unauthorized))
    );
    let wrong_flow =
        r.register_flow_with_metadata(1, AOR, request(URI, 1, 1, 60), metadata(URI, 2, 1), |_| {
            Ok::<_, ()>(())
        });
    assert_eq!(
        wrong_flow,
        Err(RegisterError::Registrar(Error::InvalidRequest))
    );
    let mut incomplete = metadata(URI, 1, 1);
    incomplete.get_mut(URI).unwrap().outbound_reg_id = None;
    let invalid = r.register_flow_with_metadata(1, AOR, request(URI, 1, 1, 60), incomplete, |_| {
        Ok::<_, ()>(())
    });
    assert_eq!(
        invalid,
        Err(RegisterError::Registrar(Error::InvalidRequest))
    );
    assert!(r.snapshot(1, AOR, None).unwrap().bindings.is_empty());
}
