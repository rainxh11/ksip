use anyhow::{Context, Result, ensure};
use ksip_runtime::{ErrorCode, Metadata, Request, Runtime, ScopedGrants, ScopedRuntime, Transport};
use std::{
    cell::Cell,
    sync::Arc,
    time::{Duration, Instant},
};
fn request(method: &str, revision: u64) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: "sip:original@tenant.invalid".into(),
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
                uri == "sip:edited@tenant.invalid" && target.uri == "sip:target@tenant.invalid"
            })?
            .map_err(|_| anyhow::anyhow!("valid event denied"))?;
        ensure!(
            target.uri == "sip:target@tenant.invalid"
                && edited.metadata.revision == 7
                && edited.metadata.method == method
                && edited.metadata.request_uri == "sip:edited@tenant.invalid"
                && edited
                    .headers
                    .iter()
                    .any(|h| h.name == "X-Scoped-Test" && h.value == b"yes"),
            "typed event or staged edit mismatch"
        );
    }
    ensure!(
        runtime
            .propose_relay(request("INVITE", 7), |uri, target| uri
                == "sip:edited@tenant.invalid"
                && target.uri == "sip:target@tenant.invalid")?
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
    println!(
        "PASS typed events, explicit grants, forbidden import, ABI version, traps and isolated invocations"
    );
    Ok(())
}
