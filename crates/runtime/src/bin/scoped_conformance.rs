//! Test a real 0.2 fixture without sending network traffic.
use anyhow::{Result, bail};
use ksip_runtime::{ErrorCode, Metadata, Request, Runtime, ScopedRuntime, Transport};

fn request() -> Request {
    Request {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: "sip:original@tenant.invalid".into(),
            source_address: "127.0.0.1".into(),
            listener: "test".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 7,
        },
        headers: vec![],
        body: vec![],
    }
}
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: scoped_conformance COMPONENT"))?;
    let component = std::fs::read(path)?;
    if Runtime::compile(&component).is_ok() {
        bail!("legacy host accepted scoped world");
    }
    if let Some(legacy_path) = std::env::args_os().nth(2)
        && ScopedRuntime::compile(&std::fs::read(legacy_path)?).is_ok()
    {
        bail!("scoped host accepted legacy world");
    }
    let runtime = ScopedRuntime::compile(&component)?;
    let (target, edited) = runtime
        .propose_relay(request(), |uri, target| {
            uri == "sip:edited@tenant.invalid" && target.uri == "sip:target@tenant.invalid"
        })?
        .map_err(|_| anyhow::anyhow!("authorized proposal rejected"))?;
    if target.uri != "sip:target@tenant.invalid"
        || edited.metadata.request_uri != "sip:edited@tenant.invalid"
        || !edited
            .headers
            .iter()
            .any(|h| h.name == "X-Scoped-Test" && h.value == b"yes")
    {
        bail!("staged edit mismatch");
    }
    if !matches!(runtime.propose_relay(request(), |_, _| false)?, Err(ref e) if matches!(e.code, ErrorCode::Unauthorized))
    {
        bail!("unauthorized relay accepted");
    }
    let mut wrong_revision = request();
    wrong_revision.metadata.revision = 8;
    if !matches!(runtime.propose_relay(wrong_revision, |_, _| true)?, Err(ref e) if matches!(e.code, ErrorCode::InvalidPhase))
    {
        bail!("event was not passed to component");
    }
    let mut invalid = request();
    invalid.metadata.method = "BAD".into();
    if !matches!(runtime.propose_relay(invalid, |_, _| true)?, Err(ref e) if matches!(e.code, ErrorCode::InvalidInput))
    {
        bail!("rejected edit did not invalidate relay");
    }
    let mut trap = request();
    trap.metadata.method = "TRAP".into();
    if runtime.propose_relay(trap, |_, _| true).is_ok() {
        bail!("guest trap returned a proposal");
    }
    println!(
        "scoped component staged URI/header; authorized relay accepted, denied policy and event mismatch rejected"
    );
    Ok(())
}
