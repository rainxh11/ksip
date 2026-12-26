use anyhow::{Context, Result, ensure};
use ksip::generation::{Generation, GenerationError, Manager, RoutingProfile};
use ksip_runtime::{
    ErrorCode, Initialization, Metadata, Request, Runtime, ScopedGrants, ScopedRuntime, Transport,
};
use std::{
    cell::Cell,
    sync::Arc,
    time::{Duration, Instant},
};
fn request(method: &str, revision: u64) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: "sip:100@source.invalid".into(),
            source_address: "127.0.0.1".into(),
            listener: "synthetic".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision,
        },
        headers: vec![],
        body: vec![],
    }
}
fn all() -> ScopedGrants {
    ScopedGrants {
        read_request_uri: true,
        rewrite_request_uri: true,
        append_header: true,
        relay: true,
    }
}
fn main() -> Result<()> {
    let mut paths = std::env::args_os().skip(1);
    let valid = std::fs::read(paths.next().context("valid component path")?)?;
    let incompatible = std::fs::read(paths.next().context("incompatible component path")?)?;
    let forbidden = std::fs::read(paths.next().context("forbidden component path")?)?;
    let legacy = std::fs::read(paths.next().context("legacy component path")?)?;
    let v2 = std::fs::read(paths.next().context("typed v2 component path")?)?;
    ensure!(
        Runtime::compile(&valid).is_err(),
        "legacy host accepted typed component"
    );
    ensure!(
        ScopedRuntime::compile(&incompatible).is_err(),
        "incompatible typed version accepted"
    );
    ensure!(
        ScopedRuntime::compile(&forbidden).is_err(),
        "ungranted imported capability linked"
    );
    let runtime = Arc::new(ScopedRuntime::compile(&valid)?);
    for method in ["INVITE", "CUSTOM"] {
        let (target, edited) = runtime
            .propose_relay_with_grants(request(method, 7), all(), |uri, target| {
                uri == "sip:100@target.invalid" && target.uri == "sip:100@target.invalid"
            })?
            .map_err(|_| anyhow::anyhow!("valid event denied"))?;
        ensure!(
            target.uri == "sip:100@target.invalid"
                && edited.metadata.revision == 7
                && edited.metadata.method == method
                && edited.metadata.request_uri == "sip:100@target.invalid"
                && edited
                    .headers
                    .iter()
                    .any(|h| h.name == "X-Policy-Trace" && h.value == b"yes"),
            "typed event or staged edit mismatch"
        );
    }
    ensure!(
        runtime
            .propose_relay(request("INVITE", 7), |uri, target| uri
                == "sip:100@target.invalid"
                && target.uri == "sip:100@target.invalid")?
            .is_ok(),
        "compatibility 0.2 API changed"
    );
    let invoked = Cell::new(false);
    let deny = runtime.propose_relay_with_grants(
        request("NOEDIT", 7),
        ScopedGrants::default(),
        |_, _| {
            invoked.set(true);
            true
        },
    )?;
    ensure!(
        matches!(deny, Err(ref e) if matches!(e.code, ErrorCode::Unauthorized)) && !invoked.get(),
        "default granted relay"
    );
    let restricted = ScopedGrants {
        relay: true,
        ..ScopedGrants::default()
    };
    ensure!(
        runtime
            .propose_relay_with_grants(request("READDENIED", 7), restricted, |_, _| true)?
            .is_ok(),
        "guest did not receive typed read denial"
    );
    for grants in [
        ScopedGrants {
            rewrite_request_uri: false,
            ..all()
        },
        ScopedGrants {
            append_header: false,
            ..all()
        },
    ] {
        ensure!(
            matches!(runtime.propose_relay_with_grants(request("INVITE", 7), grants, |_, _| true)?, Err(ref e) if matches!(e.code, ErrorCode::InvalidInput)),
            "denied edit did not invalidate proposal"
        );
    }
    ensure!(
        matches!(runtime.propose_relay_with_grants(request("BAD", 7), all(), |_, _| true)?, Err(ref e) if matches!(e.code, ErrorCode::InvalidInput)),
        "protected header allowed"
    );
    ensure!(
        matches!(runtime.propose_relay_with_grants(request("INVITE", 7), all(), |_, _| false)?, Err(ref e) if matches!(e.code, ErrorCode::Unauthorized)),
        "native authorization bypassed"
    );
    ensure!(
        matches!(runtime.propose_relay_with_grants(request("INVITE", 8), all(), |_, _| true)?, Err(ref e) if matches!(e.code, ErrorCode::InvalidPhase)),
        "event revision not applied"
    );
    let mut oversized = request("INVITE", 7);
    oversized.body = vec![0; 65537];
    ensure!(
        runtime
            .propose_relay_with_grants(oversized, all(), |_, _| true)
            .is_err(),
        "oversized event accepted"
    );
    for method in ["TRAP", "LOOP"] {
        let started = Instant::now();
        ensure!(
            runtime
                .propose_relay_with_grants(request(method, 7), all(), |_, _| true)
                .is_err(),
            "trap or loop returned a proposal"
        );
        ensure!(
            started.elapsed() < Duration::from_secs(3),
            "trap or loop was not bounded"
        );
    }
    let mut joins = Vec::new();
    for _ in 0..4 {
        let runtime = Arc::clone(&runtime);
        joins.push(std::thread::spawn(move || {
            runtime
                .propose_relay_with_grants(request("INVITE", 7), all(), |_, _| true)
                .is_ok_and(|r| r.is_ok())
        }));
    }
    for join in joins {
        ensure!(join.join().unwrap_or(false), "concurrent invocation failed");
    }
    ensure!(
        runtime
            .propose_relay_with_grants(request("INVITE", 7), all(), |_, _| true)?
            .is_ok(),
        "fresh invocation failed after trap"
    );
    let init = Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "typed-test".into(),
        state_schema: 1,
    };
    ensure!(
        matches!(
            Generation::stage(&valid, &init, 1),
            Err(GenerationError::CompileOrInstantiate)
        ),
        "typed component accepted as legacy"
    );
    let legacy_first =
        Generation::stage(&legacy, &init, 1).map_err(|e| anyhow::anyhow!("stage legacy: {e:?}"))?;
    ensure!(
        legacy_first.legacy_runtime().is_some()
            && legacy_first
                .propose_typed(request("INVITE", 7), |_, _| true)
                .is_err(),
        "legacy generation executed typed path"
    );
    let first = Generation::stage_typed(&valid, &init, 1, all())
        .map_err(|e| anyhow::anyhow!("stage typed: {e:?}"))?;
    ensure!(
        first.legacy_runtime().is_none() && matches!(first.profile(), RoutingProfile::Scoped(_)),
        "typed generation exposed legacy runtime"
    );
    let mut manager = Manager::new(first);
    let pinned = manager.active();
    ensure!(
        pinned
            .propose_typed(request("INVITE", 7), |_, _| true)
            .is_ok_and(|r| r.is_ok()),
        "typed generation invocation failed"
    );
    ensure!(
        matches!(
            Generation::stage_typed(&incompatible, &init, 2, all()),
            Err(GenerationError::CompileOrInstantiate)
        ),
        "bad ABI staged"
    );
    ensure!(
        matches!(
            Generation::stage_typed(&forbidden, &init, 2, all()),
            Err(GenerationError::CompileOrInstantiate)
        ),
        "ungranted capability staged"
    );
    ensure!(
        manager.active().id == 1,
        "rejected typed deployment changed active generation"
    );
    let legacy_candidate = Generation::stage(&legacy, &init, 2)
        .map_err(|e| anyhow::anyhow!("stage legacy candidate: {e:?}"))?;
    ensure!(
        matches!(
            manager.activate(1, legacy_candidate),
            Err(GenerationError::IncompatibleConfiguration)
        ),
        "typed generation silently fell back to legacy"
    );
    let restricted = ScopedGrants {
        relay: false,
        ..all()
    };
    let changed = Generation::stage_typed(&valid, &init, 2, restricted)
        .map_err(|e| anyhow::anyhow!("stage restricted: {e:?}"))?;
    ensure!(
        matches!(
            manager.activate(1, changed),
            Err(GenerationError::IncompatibleConfiguration)
        ),
        "grant change activated"
    );
    let second = Generation::stage_typed(&v2, &init, 2, all())
        .map_err(|e| anyhow::anyhow!("stage second: {e:?}"))?;
    ensure!(
        matches!(
            manager.activate(0, Arc::clone(&second)),
            Err(GenerationError::StaleActive)
        ),
        "stale typed activation succeeded"
    );
    manager
        .activate(1, second)
        .map_err(|e| anyhow::anyhow!("activate typed: {e:?}"))?;
    ensure!(
        manager.active().id == 2 && pinned.id == 1,
        "typed generation not pinned"
    );
    let active_result = manager
        .active()
        .propose_typed(request("INVITE", 7), |_, _| true)
        .map_err(|_| anyhow::anyhow!("active invocation failed"))?
        .map_err(|_| anyhow::anyhow!("active proposal denied"))?;
    ensure!(
        active_result
            .1
            .headers
            .iter()
            .any(|h| h.name == "X-Policy-Trace" && h.value == b"v2"),
        "new generation marker missing"
    );
    let old_result = pinned
        .propose_typed(request("INVITE", 7), |_, _| true)
        .map_err(|_| anyhow::anyhow!("pinned invocation failed"))?
        .map_err(|_| anyhow::anyhow!("pinned proposal denied"))?;
    ensure!(
        old_result
            .1
            .headers
            .iter()
            .any(|h| h.name == "X-Policy-Trace" && h.value == b"yes"),
        "pinned generation changed"
    );

    ensure!(
        pinned
            .propose_typed(request("INVITE", 7), |_, _| true)
            .is_ok_and(|r| r.is_ok()),
        "pinned typed generation stopped working"
    );
    let pinned_second = manager.active();
    let restored = Generation::stage_typed(&valid, &init, 3, all())
        .map_err(|e| anyhow::anyhow!("stage authorized rollback: {e:?}"))?;
    manager
        .activate(2, restored)
        .map_err(|e| anyhow::anyhow!("activate authorized rollback: {e:?}"))?;
    let restored_result = manager
        .active()
        .propose_typed(request("INVITE", 7), |_, _| true)
        .map_err(|_| anyhow::anyhow!("restored invocation failed"))?
        .map_err(|_| anyhow::anyhow!("restored proposal denied"))?;
    ensure!(
        restored_result
            .1
            .headers
            .iter()
            .any(|h| h.name == "X-Policy-Trace" && h.value == b"yes"),
        "authorized rollback did not restore v1 behavior"
    );
    let second_result = pinned_second
        .propose_typed(request("INVITE", 7), |_, _| true)
        .map_err(|_| anyhow::anyhow!("v2 pinned invocation failed"))?
        .map_err(|_| anyhow::anyhow!("v2 pinned proposal denied"))?;
    ensure!(
        second_result
            .1
            .headers
            .iter()
            .any(|h| h.name == "X-Policy-Trace" && h.value == b"v2"),
        "v2 pinned generation changed during rollback"
    );
    ensure!(
        manager.collect(&[]).is_empty(),
        "live typed generation retired"
    );
    drop(pinned);
    ensure!(
        manager.collect(&[]) == vec![1],
        "unpinned typed generation not drained"
    );
    drop(pinned_second);
    ensure!(
        manager.collect(&[]) == vec![2],
        "unpinned v2 generation not drained"
    );
    let denied = Generation::stage_typed(&valid, &init, 9, ScopedGrants::default())
        .map_err(|e| anyhow::anyhow!("stage denied: {e:?}"))?;
    ensure!(
        denied.legacy_runtime().is_none()
            && matches!(denied.propose_typed(request("NOEDIT", 7), |_, _| true), Ok(Err(ref e)) if matches!(e.code, ErrorCode::Unauthorized)),
        "default-deny typed generation fell back to legacy"
    );
    println!(
        "PASS typed events, grants, version/capability rejection, traps and pinned deployment"
    );
    Ok(())
}
