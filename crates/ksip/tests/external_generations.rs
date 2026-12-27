//! Run only with the isolated managed lab and prepared ABI probe.
use ksip::generation::{Generation, GenerationError, Manager};
use ksip_runtime::{
    Decision, Initialization, Metadata, Request, Transport,
    external::{Control, Registry},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

fn request(user: u16, revision: u64) -> Request {
    Request {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: format!("sip:{user}@lab.invalid"),
            source_address: "172.29.78.20:5061".into(),
            listener: "172.29.78.10:5060".into(),
            protocol: Transport::Udp,
            transaction_id: Some(user.to_string()),
            revision,
        },
        headers: vec![],
        body: vec![],
    }
}

#[test]
#[ignore = "requires synthetic external service containers and managed.wasm"]
fn hot_swap_while_direct_and_deferred_requests_are_outstanding() {
    let path = std::env::var_os("KSIP_EXTERNAL_CONFIG").expect("isolated profile");
    let config = ksip_config::Config::load(std::path::Path::new(&path)).unwrap();
    let bytes = &config.component;
    let mut profile = config.external.unwrap();
    // This address is assigned only on the isolated Compose network.
    let listener = std::net::TcpListener::bind("172.29.77.31:6380").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut fault = profile
        .service
        .iter()
        .find(|s| s.name == "cache")
        .unwrap()
        .clone();
    let upstream = fault.address;
    fault.name = "loss".into();
    fault.address = listener.local_addr().unwrap();
    fault.timeout_ms = 180;
    profile.service.push(fault);
    let slots = profile.stores;
    let registry = Registry::new(profile.clone(), bytes, &config.domain, &[]).unwrap();
    let init = Initialization {
        generation: 1,
        config_json: config.config_json,
        config_digest: config.config_digest,
        state_schema: 1,
    };
    let stage = |id| Generation::stage_external(bytes, &init, id, registry.clone()).unwrap();
    let mut manager = Manager::new(stage(1));
    assert!(Generation::stage_external(b"unapproved", &init, 2, registry.clone()).is_err());
    // Even an approved digest cannot grant an unsupported Preview 2 ABI.
    let mut incompatible_bytes = bytes.to_vec();
    let version = b"wasi:http/types@0.2.12";
    let matches: Vec<_> = incompatible_bytes
        .windows(version.len())
        .enumerate()
        .filter_map(|(i, v)| (v == version).then_some(i))
        .collect();
    assert!(!matches.is_empty());
    for start in matches {
        incompatible_bytes[start + version.len() - 1] = b'1';
    }
    let mut bad_profile = profile.clone();
    use sha2::{Digest, Sha256};
    bad_profile.components = vec![format!("{:x}", Sha256::digest(&incompatible_bytes))];
    let bad_registry =
        Registry::new(bad_profile, &incompatible_bytes, &config.domain, &[]).unwrap();
    assert!(Generation::stage_external(&incompatible_bytes, &init, 2, bad_registry).is_err());
    assert_eq!(manager.active().id, 1);
    profile.service[0].epoch += 1;
    let replacement = Registry::new(profile, bytes, &config.domain, &[]).unwrap();
    let incompatible = Generation::stage_external(bytes, &init, 2, replacement).unwrap();
    assert_eq!(
        manager.activate(1, incompatible),
        Err(GenerationError::IncompatibleConfiguration)
    );
    assert_eq!(manager.active().id, 1);
    let candidate = stage(2);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let original = manager.active();
        let active = original.external().unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        for (user, expected) in [(146, b":1\r\n".as_slice()), (148, b"$1\r\n".as_slice())] {
            // Pass AUTH through verbatim. Suppress a real successful INCR reply
            // or substitute an unsolicited redirect for the GET reply.
            let fault = async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let (client, _) = listener.accept().await.unwrap();
                let remote = tokio::net::TcpStream::connect(upstream).await.unwrap();
                let (mut from_guest, mut to_guest) = client.into_split();
                let (mut from_db, mut to_db) = remote.into_split();
                let pipe = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_guest, &mut to_db).await;
                });
                let mut auth = [0; 5];
                from_db.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth, b"+OK\r\n");
                to_guest.write_all(&auth).await.unwrap();
                let mut reply = [0; 4];
                from_db.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, expected);
                if user == 146 {
                    tokio::time::sleep(Duration::from_millis(220)).await;
                } else {
                    to_guest
                        .write_all(b"-MOVED 1 172.29.77.13:8080\r\n")
                        .await
                        .unwrap();
                }
                pipe.abort();
            };
            let call = active.invoke(
                &original.init,
                request(user, 1),
                Arc::default(),
                Instant::now() + Duration::from_secs(1),
            );
            let (result, ()) = tokio::join!(call, async {
                tokio::time::timeout(Duration::from_secs(1), fault)
                    .await
                    .unwrap();
            });
            assert!(matches!(result, Ok(Decision::Relay(_))));
            if user == 146 {
                assert_eq!(
                    registry.operation_records().last().unwrap().status,
                    ksip_runtime::external::EffectStatus::Unknown
                );
                assert!(matches!(
                    active
                        .invoke(
                            &original.init,
                            request(147, 1),
                            Arc::default(),
                            Instant::now() + Duration::from_secs(1)
                        )
                        .await,
                    Ok(Decision::Relay(_))
                ));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let Ok(Decision::Suspend(job)) = active
            .invoke(&original.init, request(106, 1), Arc::default(), deadline)
            .await
        else {
            panic!("missing suspension")
        };
        assert_eq!(registry.available(), slots);
        let operation = registry.prepare_defer(&job).unwrap();
        let direct = Arc::new(Control::default());
        let deferred = Arc::new(Control::default());
        let (old_result, completion, ()) = tokio::join!(
            active.invoke(&original.init, request(102, 1), direct.clone(), deadline),
            registry.deferred(deferred.clone(), operation.clone(), job, deadline),
            async {
                tokio::time::timeout(Duration::from_millis(250), async {
                    while !(direct.attempted() && deferred.attempted()) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(registry.available(), slots - 1);
                manager.activate(1, candidate).unwrap();
                assert!(manager.collect(&[]).is_empty());
                let new = manager.active();
                assert_eq!(new.init.generation, 2);
                assert!(Arc::ptr_eq(&new.external().unwrap().registry, &registry));
                let call = new
                    .external()
                    .unwrap()
                    .invoke(&new.init, request(105, 1), Arc::default(), deadline)
                    .await;
                assert!(matches!(call, Ok(Decision::Relay(_))));
            }
        );
        assert!(old_result.is_err());
        let completion = completion.unwrap();
        assert_eq!(completion.operation_id, operation);
        let pinned = manager.get(1).unwrap();
        assert!(Arc::ptr_eq(&pinned, &original));
        let result = pinned
            .external()
            .unwrap()
            .invoke_event(
                &pinned.init,
                request(106, 3),
                Arc::default(),
                deadline,
                Some(completion),
            )
            .await;
        assert!(matches!(result,Ok(Decision::Respond(r)) if r.status==503));
        assert_eq!(registry.available(), slots);
        assert!(
            registry
                .pool_usage()
                .iter()
                .all(|(_, busy, _, _)| *busy == 0)
        );
    });
    assert_eq!(manager.collect(&[]), vec![1]);
    for id in 3..=5 {
        manager.activate(id - 1, stage(id)).unwrap();
    }
    let retry = stage(6);
    assert_eq!(
        manager.activate(5, retry.clone()),
        Err(GenerationError::Capacity)
    );
    assert_eq!(manager.active().id, 5);
    assert_eq!(manager.collect(&[]), vec![2, 3, 4]);
    manager.activate(5, retry).unwrap();
    assert_eq!(manager.collect(&[]), vec![5]);
    assert_eq!(manager.active().id, 6);
}
