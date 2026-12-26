use anyhow::{Context, Result, ensure};
use ksip::generation::{Generation, GenerationError, Manager};
use ksip_runtime::{
    Decision, ErrorCode, Header, Initialization, Metadata, ProxyFailure, ProxyProposal, Request,
    Transport,
};
use std::{cell::Cell, sync::Arc};

fn initial() -> Initialization {
    Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "host-conformance".into(),
        state_schema: 1,
    }
}
fn request(method: &str) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: "sip:100@source.invalid".into(),
            source_address: "127.0.0.1:5061".into(),
            listener: "synthetic".into(),
            protocol: Transport::Udp,
            transaction_id: Some("opaque-test".into()),
            revision: 42,
        },
        headers: vec![
            Header {
                name: "X-Remove".into(),
                value: b"remove".to_vec(),
            },
            Header {
                name: "X-Keep".into(),
                value: b"keep".to_vec(),
            },
        ],
        body: b"synthetic body".to_vec(),
    }
}
fn assert_staged(generation: &Generation) -> Result<()> {
    let called = Cell::new(false);
    let proposal = generation
        .legacy_runtime()
        .expect("legacy generation")
        .propose_edited_relay(&generation.init, request("INVITE"), |uri, target| {
            called.set(true);
            uri == "sip:100@target.invalid"
                && target.uri == "sip:100@target.invalid"
                && target.listener.is_none()
        })?
        .map_err(|_| anyhow::anyhow!("authorized edited proposal rejected"))?;
    let (target, edited) = proposal;
    ensure!(called.get(), "native authorization was not invoked");
    ensure!(target.uri == "sip:100@target.invalid", "target mismatch");
    ensure!(
        edited.metadata.request_uri == "sip:100@target.invalid" && edited.metadata.revision == 42,
        "metadata mismatch"
    );
    ensure!(
        edited.metadata.source_address == "127.0.0.1:5061" && edited.body == b"synthetic body",
        "original data changed"
    );
    ensure!(
        edited.headers.len() == 2
            && edited
                .headers
                .iter()
                .any(|h| h.name == "X-Policy-Trace" && h.value == b"staged")
            && edited
                .headers
                .iter()
                .any(|h| h.name == "X-Keep" && h.value == b"keep"),
        "staged header edits mismatch"
    );
    Ok(())
}
fn assert_failures(generation: &Generation) -> Result<()> {
    let called = Cell::new(false);
    for method in ["BADHDR", "BADURI"] {
        let result = generation
            .legacy_runtime()
            .expect("legacy generation")
            .propose_edited_relay(&generation.init, request(method), |_, _| {
                called.set(true);
                true
            })?;
        ensure!(
            matches!(result, Err(ref e) if matches!(e.code, ErrorCode::InvalidInput)),
            "invalid edit accepted"
        );
    }
    ensure!(
        !called.get(),
        "authorization called after invalid staged edit"
    );
    ensure!(
        generation
            .legacy_runtime()
            .expect("legacy generation")
            .propose_edited_relay(&generation.init, request("BADTARGET"), |_, _| true)
            .is_err(),
        "invalid target accepted"
    );
    ensure!(
        generation
            .legacy_runtime()
            .expect("legacy generation")
            .propose_edited_relay(&generation.init, request("BADREPLY"), |_, _| true)
            .is_err(),
        "invalid reply accepted"
    );
    ensure!(
        matches!(generation.legacy_runtime().expect("legacy generation").propose_edited_relay(&generation.init, request("DENY"), |_, _| true)?, Err(ref e) if matches!(e.code, ErrorCode::InvalidPhase)),
        "non-relay decision exposed edits"
    );
    ensure!(
        matches!(generation.legacy_runtime().expect("legacy generation").propose_edited_relay(&generation.init, request("INVITE"), |_, _| false)?, Err(ref e) if matches!(e.code, ErrorCode::Unauthorized)),
        "native denial bypassed"
    );
    ensure!(
        generation
            .legacy_runtime()
            .expect("legacy generation")
            .propose_edited_relay(&generation.init, request("TRAP"), |_, _| true)
            .is_err(),
        "guest trap accepted"
    );
    let outcome = generation
        .legacy_runtime()
        .expect("legacy generation")
        .invoke_for_proxy_with_staged_edits(&generation.init, request("INVITE"), |uri, target| {
            uri == "sip:100@target.invalid" && target.uri == "sip:100@target.invalid"
        });
    ensure!(
        matches!(outcome, Ok(Ok(ProxyProposal::Relay { ref target, request: ref edited })) if target.uri == "sip:100@target.invalid" && edited.metadata.request_uri == "sip:100@target.invalid" && edited.headers.iter().any(|h| h.name == "X-Policy-Trace" && h.value == b"staged")),
        "single-pass relay did not retain authorized edits"
    );
    let outcome = generation
        .legacy_runtime()
        .expect("legacy generation")
        .invoke_for_proxy_with_staged_edits(&generation.init, request("INVITE"), |_, _| false);
    ensure!(
        matches!(outcome, Ok(Err(ref error)) if matches!(error.code, ErrorCode::Unauthorized)),
        "single-pass relay bypassed authorization"
    );
    let nonrelay_authorized = Cell::new(false);
    for (method, drop) in [("DENY", false), ("DROP", true)] {
        let outcome = generation
            .legacy_runtime()
            .expect("legacy generation")
            .invoke_for_proxy_with_staged_edits(&generation.init, request(method), |_, _| {
                nonrelay_authorized.set(true);
                false
            });
        if drop {
            ensure!(
                matches!(outcome, Ok(Ok(ProxyProposal::Decision(Decision::Drop)))),
                "drop decision was not preserved"
            );
        } else {
            ensure!(
                matches!(outcome, Ok(Ok(ProxyProposal::Decision(Decision::Respond(ref reply)))) if reply.status == 403),
                "denial was not preserved"
            );
        }
    }
    ensure!(
        !nonrelay_authorized.get(),
        "authorization callback ran for a non-relay decision"
    );
    for method in ["BADHDRDENY", "BADHDRDROP"] {
        let outcome = generation
            .legacy_runtime()
            .expect("legacy generation")
            .invoke_for_proxy_with_staged_edits(&generation.init, request(method), |_, _| true);
        ensure!(
            matches!(outcome, Ok(Err(ref error)) if matches!(error.code, ErrorCode::InvalidInput)),
            "nonrelay with rejected edit was accepted"
        );
    }
    ensure!(
        matches!(
            generation
                .legacy_runtime()
                .expect("legacy generation")
                .invoke_for_proxy_with_staged_edits(&generation.init, request("TRAP"), |_, _| true),
            Err(ProxyFailure::GuestTrap)
        ),
        "guest trap classification lost"
    );
    ensure!(
        matches!(
            generation
                .legacy_runtime()
                .expect("legacy generation")
                .invoke_for_proxy_with_staged_edits(
                    &generation.init,
                    request("BADTARGET"),
                    |_, _| true
                ),
            Err(ProxyFailure::Other)
        ),
        "invalid target classification lost"
    );
    assert_staged(generation).context("fresh invocation after trap")?;
    Ok(())
}
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .context("usage: ksip-host-conformance COMPONENT")?;
    let component = std::fs::read(path)?;
    let init = initial();
    let first = Generation::stage(&component, &init, 1)
        .map_err(|e| anyhow::anyhow!("initial deployment: {e:?}"))?;
    let mut manager = Manager::new(first);
    let pinned = manager.active();
    assert_staged(&pinned)?;
    assert_failures(&pinned)?;
    ensure!(
        matches!(
            Generation::stage(b"invalid component", &init, 2),
            Err(GenerationError::CompileOrInstantiate)
        ),
        "invalid format admitted"
    );
    ensure!(
        manager.active().id == 1,
        "invalid format changed active generation"
    );
    let mut bad_config = init.clone();
    bad_config.config_digest.push_str("-other");
    let incompatible = Generation::stage(&component, &bad_config, 2)
        .map_err(|e| anyhow::anyhow!("stage incompatible: {e:?}"))?;
    ensure!(
        matches!(
            manager.activate(1, incompatible),
            Err(GenerationError::IncompatibleConfiguration)
        ),
        "configuration mismatch activated"
    );
    ensure!(
        manager.active().id == 1,
        "rejected configuration changed active generation"
    );
    let second =
        Generation::stage(&component, &init, 2).map_err(|e| anyhow::anyhow!("stage v2: {e:?}"))?;
    ensure!(
        matches!(
            manager.activate(0, Arc::clone(&second)),
            Err(GenerationError::StaleActive)
        ),
        "stale activation succeeded"
    );
    manager
        .activate(1, second)
        .map_err(|e| anyhow::anyhow!("activate v2: {e:?}"))?;
    ensure!(
        manager.active().id == 2 && pinned.id == 1,
        "generation pin changed"
    );
    assert_staged(&pinned)?;
    ensure!(
        matches!(
            Generation::stage(&component, &init, 3),
            Err(GenerationError::InitializationRejected)
        ),
        "rejected init activated"
    );
    ensure!(
        matches!(
            Generation::stage(&component, &init, 4),
            Err(GenerationError::CompileOrInstantiate)
        ),
        "init trap activated"
    );
    ensure!(
        manager.active().id == 2,
        "failed deployment changed active generation"
    );
    assert_failures(&manager.active())?;
    ensure!(manager.collect(&[]).is_empty(), "pinned generation retired");
    drop(pinned);
    ensure!(
        manager.collect(&[]) == vec![1],
        "unpinned generation did not drain"
    );
    println!(
        "PASS deployed staged relay, denial and trap isolation, failed deployment and generation pinning"
    );
    Ok(())
}
