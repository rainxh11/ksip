//! Isolated network checks. Requires the synthetic Compose lab and ABI probe.
use ksip_runtime::{
    Decision, Initialization, Metadata, ProxyFailure, Request, Runtime, Transport,
    external::{Control, ExternalRuntime, Registry},
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

fn request(user: u32) -> Request {
    Request {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: format!("sip:{user}@lab.invalid"),
            source_address: "172.29.78.20:5061".into(),
            listener: "172.29.78.10:5060".into(),
            protocol: Transport::Udp,
            transaction_id: Some(user.to_string()),
            revision: 1,
        },
        headers: vec![],
        body: vec![],
    }
}

fn main() -> anyhow::Result<()> {
    let config = ksip_config::Config::load(std::path::Path::new(
        &std::env::args().nth(1).expect("probe config"),
    ))?;
    let bytes = &config.component;
    assert!(Runtime::compile(bytes).is_err());
    let profile = config.external.expect("external profile");
    let slots = profile.stores;
    let database = !profile.guest_secrets.is_empty();
    let managed = !profile.service.is_empty();
    let tls = managed && profile.service.iter().all(|s| s.ca_file.is_some());
    let registry = Registry::new(profile, bytes, &config.domain, &[])?;
    let runtime = ExternalRuntime::compile(bytes, registry.clone())?;
    let init = Initialization {
        generation: 1,
        config_json: config.config_json,
        config_digest: config.config_digest,
        state_schema: 1,
    };
    runtime.validate(&init)?;
    let executor = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    executor.block_on(async {
        if tls {
            secure_services(&runtime,&init).await;
            assert_eq!(registry.available(),slots);
            return;
        }
        for user in [100,101,110,111,112,113,114,115,116,117,118,119].into_iter().chain([120,121].into_iter().filter(|_|database)).chain([103,105,130,131,132,133,134,135,136,137,138,139].into_iter().filter(|_|managed)) {
            let ctl=Arc::new(Control::default());
            let result=runtime.invoke(&init,request(user),ctl.clone(),Instant::now()+Duration::from_secs(1)).await;
            println!("fixture={user} attempted={} result={result:?}",ctl.attempted());
            assert_eq!(ctl.attempted(),!matches!(user,111|117|131));
            match user {
                101=>assert!(matches!(result,Ok(Decision::Respond(r)) if r.status==403)),
                116|133=>assert!(matches!(result,Err(ProxyFailure::Other))),
                117=>assert!(matches!(result,Err(ProxyFailure::GuestTrap))),
                _=>assert!(matches!(result,Ok(Decision::Relay(t)) if t.uri==format!("sip:{user}@upstream.invalid"))),
            }
            assert_eq!(registry.available(),slots);
        }
        let ctl=Arc::new(Control::default());
        let deadline=Instant::now()+Duration::from_secs(1);
        let slow=runtime.invoke(&init,request(102),ctl.clone(),deadline);
        let (result,())=tokio::join!(slow,async {
            tokio::time::timeout(Duration::from_millis(250),async {
                while !ctl.attempted() {tokio::task::yield_now().await;}
            }).await.unwrap();
            assert_eq!(registry.available(),slots-1);
            let fast=runtime.invoke(&init,request(100),Arc::default(),deadline).await;
            assert!(matches!(fast,Ok(Decision::Relay(_))));
            ctl.cancel();
        });
        assert!(result.is_err());
        assert_eq!(registry.available(),slots);
        let now=Instant::now();
        let result=runtime.invoke(&init,request(102),Arc::default(),now+Duration::from_millis(80)).await;
        assert!(result.is_err() && now.elapsed()<Duration::from_millis(300));
        assert_eq!(registry.available(),slots);
        println!("concurrent request, cancel and shorter native deadline passed");
        if managed {
            let call = |user| runtime.invoke(&init,request(user),Arc::default(),Instant::now()+Duration::from_secs(1));
            let (a,b,())=tokio::join!(call(140),call(140),async {
                tokio::time::timeout(Duration::from_millis(200),async {
                    while !registry.pool_usage().iter().any(|(name,busy,_,_)|name=="billing" && *busy==2) {
                        tokio::task::yield_now().await;
                    }
                }).await.unwrap();
                assert!(matches!(call(141).await,Ok(Decision::Relay(_))));
                let (a,b)=tokio::join!(call(142),call(142));
                assert!(matches!(a,Ok(Decision::Relay(_))) && matches!(b,Ok(Decision::Relay(_))));
            });
            assert!(matches!(a,Ok(Decision::Relay(_))) && matches!(b,Ok(Decision::Relay(_))));
            assert!(matches!(call(105).await,Ok(Decision::Relay(_))));
            assert!(registry.pool_usage().iter().all(|(_,n,idle,_)| *n==0 && *idle<=2));
            println!("managed pool saturation, concurrent increments and recovery passed");
            assert!(matches!(call(143).await,Ok(Decision::Relay(_))));
            assert!(registry.operation_records().iter().rev().take(2).any(|r| r.service=="billing" && r.status==ksip_runtime::external::EffectStatus::Unknown));
            assert!(matches!(call(144).await,Ok(Decision::Relay(_))));
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(matches!(call(145).await,Ok(Decision::Relay(_))));
            for user in [150,151,152,153] {
                let ctl=Arc::new(Control::default());
                let result=runtime.invoke(&init,request(user),ctl.clone(),Instant::now()+Duration::from_secs(1)).await;
                if user==151 {assert!(matches!(result,Ok(Decision::Relay(_))));}
                else {assert!(matches!(result,Err(ProxyFailure::Other)),"case {user}: {result:?}");}
                assert_eq!(ctl.attempted(),user==153);
                assert_eq!(registry.available(),slots);
            }
            println!("unknown write reconciliation, expiry, CPU, memory, handle and TCP trap checks passed");
            let Ok(Decision::Suspend(job))=call(104).await else {panic!("defer rejected")};
            assert_eq!(registry.available(),slots);
            let mut invalid=job.clone();
            invalid.continuation[0]=2;
            assert!(registry.prepare_defer(&invalid).is_none());
            invalid=job.clone();
            invalid.operation.path="/foreign".into();
            assert!(registry.prepare_defer(&invalid).is_none());
            let id=registry.prepare_defer(&job).unwrap();
            let canceled=Arc::new(Control::default());
            canceled.cancel();
            let deadline=Instant::now()+Duration::from_secs(1);
            assert!(registry.deferred(canceled.clone(),id.clone(),job.clone(),deadline).await.is_none());
            assert!(!canceled.attempted());
            let outcome=registry.deferred(Arc::default(),id.clone(),job,deadline).await.unwrap();
            assert_eq!(outcome.operation_id,id);
            assert_eq!(registry.available(),slots);
            let result=runtime.invoke_event(&init,request(104),Arc::default(),deadline,Some(outcome)).await;
            assert!(matches!(result,Ok(Decision::Relay(t)) if t.uri=="sip:104@upstream.invalid"));
            let Ok(Decision::Suspend(job))=call(106).await else {panic!("slow defer rejected")};
            let id=registry.prepare_defer(&job).unwrap();
            let ctl=Arc::new(Control::default());
            let slow=registry.deferred(ctl.clone(),id,job,deadline);
            let (reply,())=tokio::join!(slow,async {
                tokio::time::timeout(Duration::from_millis(200),async {
                    while !ctl.attempted() {tokio::task::yield_now().await;}
                }).await.unwrap();
                assert_eq!(registry.available(),slots);
                registry.revoked.store(true,std::sync::atomic::Ordering::Release);
                registry.drain_revoked();
            });
            assert!(reply.is_none());
            assert!(call(105).await.is_err());
            assert!(registry.pool_usage().iter().all(|(_,n,idle,_)| *n==0 && *idle==0));
            println!("defer, Store release, fresh resume, revocation and pool drain passed");
        }
    });
    Ok(())
}

async fn secure_services(runtime: &ExternalRuntime, init: &Initialization) {
    let call = |user| {
        runtime.invoke(
            init,
            request(user),
            Arc::default(),
            Instant::now() + Duration::from_secs(1),
        )
    };
    for user in [103, 157, 158, 130] {
        let result = call(user).await;
        assert!(
            matches!(result, Ok(Decision::Relay(_))),
            "TLS case {user}: {result:?}"
        );
    }
    println!(
        "authenticated managed HTTPS, Redis TLS, PostgreSQL SSL and hostname rejection passed"
    );
    let (held, ()) = tokio::join!(call(154), async {
        tokio::time::timeout(Duration::from_millis(130), async {
            while !matches!(call(156).await, Ok(Decision::Relay(_))) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        let started = Instant::now();
        assert!(matches!(call(155).await, Ok(Decision::Relay(_))));
        assert!(started.elapsed() >= Duration::from_millis(95));
    });
    assert!(matches!(held, Ok(Decision::Relay(_))));
    assert!(matches!(call(157).await, Ok(Decision::Relay(_))));
    assert!(
        runtime
            .registry
            .pool_usage()
            .iter()
            .all(|(_, busy, _, _)| *busy == 0)
    );
    println!("PostgreSQL advisory lock timeout and clean recovery passed");
}
