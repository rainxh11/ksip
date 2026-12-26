//! Executed after the pinned SDK build; not part of artifact-free unit tests.
use ksip::generation::{Generation, GenerationError, Manager};
use ksip_runtime::{Decision, Initialization, Metadata, Request, Runtime, Transport};
use std::{path::PathBuf, sync::Arc};

fn init(id: u64) -> Initialization {
    Initialization {
        generation: id,
        config_json: b"{}".to_vec(),
        config_digest: "fixture".into(),
        state_schema: 1,
    }
}

fn invite(user: &str) -> Request {
    Request {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: format!("sip:{user}@sip.lab.invalid"),
            source_address: "127.0.0.1:5061".into(),
            listener: "test".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 0,
        },
        headers: vec![],
        body: vec![],
    }
}

#[test]
#[ignore = "requires built SDK guest artifacts"]
fn real_components_stage_activate_and_drain() {
    let root = PathBuf::from(
        std::env::var_os("KSIP_ARTIFACTS")
            .expect("KSIP_ARTIFACTS must name the guest artifact directory"),
    );
    let bytes = std::fs::read(root.join("proxy.wasm")).unwrap();
    let v2 = std::fs::read(root.join("phase5-deny.wasm")).unwrap();
    let faulty = std::fs::read(root.join("failure.wasm")).unwrap();
    let initial = init(1);
    let runtime = Arc::new(Runtime::compile(&bytes).unwrap());
    assert!(runtime.validate(&initial).unwrap().is_ok());
    let mut manager = Manager::new(Generation::new(runtime, Arc::new(initial.clone())));
    let old_worker = manager.active();
    assert!(matches!(
        old_worker
            .legacy_runtime()
            .expect("legacy generation")
            .invoke_for_proxy(&old_worker.init, invite("100"))
            .unwrap(),
        Ok(Decision::Relay(_))
    ));
    assert!(matches!(
        Generation::stage(b"bad component", &initial, 2),
        Err(GenerationError::CompileOrInstantiate)
    ));
    let mut invalid = initial.clone();
    invalid.state_schema = 0;
    assert!(matches!(
        Generation::stage(&bytes, &invalid, 2),
        Err(GenerationError::InitializationRejected)
    ));
    assert_eq!(manager.active().id, 1);
    let mut changed = initial.clone();
    changed.config_digest.push('x');
    let incompatible = Generation::stage(&bytes, &changed, 2).unwrap();
    assert_eq!(
        manager.activate(1, incompatible),
        Err(GenerationError::IncompatibleConfiguration)
    );
    let second = Generation::stage(&v2, &initial, 2).unwrap();
    assert!(
        matches!(second.legacy_runtime().expect("legacy generation").invoke_for_proxy(&second.init, invite("100")).unwrap(), Ok(Decision::Respond(ref reply)) if reply.status == 403)
    );
    assert!(matches!(
        second
            .legacy_runtime()
            .expect("legacy generation")
            .invoke_for_proxy(&second.init, invite("101"))
            .unwrap(),
        Ok(Decision::Relay(_))
    ));
    let broken = Generation::stage(&faulty, &initial, 2).unwrap();
    assert!(
        broken
            .legacy_runtime()
            .expect("legacy generation")
            .invoke_for_proxy(&broken.init, invite("100"))
            .is_err()
    );
    drop(broken);
    assert_eq!(
        manager.activate(0, Arc::clone(&second)),
        Err(GenerationError::StaleActive)
    );
    manager.activate(1, second).unwrap();
    assert!(manager.collect(&[]).is_empty());
    drop(old_worker);
    assert!(manager.collect(&[1]).is_empty());
    assert_eq!(manager.collect(&[]), vec![1]);
    for id in 3..=5 {
        manager
            .activate(id - 1, Generation::stage(&bytes, &initial, id).unwrap())
            .unwrap();
    }
    assert_eq!(
        manager.activate(5, Generation::stage(&bytes, &initial, 6).unwrap()),
        Err(GenerationError::Capacity)
    );
    assert_eq!(manager.collect(&[2, 3, 4]), Vec::<u64>::new());
    assert_eq!(manager.collect(&[3, 4]), vec![2]);
    manager
        .activate(5, Generation::stage(&bytes, &initial, 6).unwrap())
        .unwrap();
    assert_eq!(manager.active().id, 6);
}
