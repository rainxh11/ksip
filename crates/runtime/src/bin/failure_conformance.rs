//! Exercise conservative recovery classification against real guest components.
use anyhow::{Result, bail};
use ksip_runtime::{
    Decision, ErrorCode, Initialization, Metadata, ProxyFailure, Request, Runtime, Transport,
};
use std::io::Read;
fn load(path: &std::ffi::OsStr) -> Result<Runtime> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    Ok(Runtime::compile(&bytes)?)
}
fn init(schema: u32) -> Initialization {
    Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema: schema,
    }
}
fn request(method: &str) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: "sip:bob@sip.lab.invalid".into(),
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
fn parking(directory: &std::ffi::OsStr) -> Result<()> {
    let directory = std::path::Path::new(directory);
    let uri = "sip:m-alice.blue@local.sip";
    let input = |listener: &str| {
        let mut event = request("INVITE");
        event.metadata.request_uri = uri.into();
        event.metadata.source_address.clear();
        event.metadata.listener = listener.into();
        event.metadata.revision = if listener == "pbx-offline" { 1 } else { 2 };
        event
    };
    for name in ["allow", "deny-inbound", "trap-inbound"] {
        let runtime = load(directory.join(format!("{name}.wasm")).as_os_str())?;
        for phase in ["pbx-offline", "pbx-inbound", "pbx-offline"] {
            let result = runtime.invoke_for_recovery_check(&init(1), input(phase));
            let valid = match (name, phase) {
                ("deny-inbound", "pbx-inbound") => matches!(result, Ok(Ok(Decision::Drop))),
                ("trap-inbound", "pbx-inbound") => matches!(result, Err(ProxyFailure::GuestTrap)),
                _ => {
                    matches!(result, Ok(Ok(Decision::Relay(target))) if target.uri == uri && target.listener.is_none())
                }
            };
            if !valid {
                bail!("unexpected {phase} outcome from {name}");
            }
        }
        println!("PASS {name}: offline admission, resume classification and recovery");
    }
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 {
        bail!("usage: failure_conformance FAILURE_COMPONENT TEST_COMPONENT | --parking DIRECTORY");
    }
    if args[0] == "--parking" {
        return parking(&args[1]);
    }
    let failure = load(&args[0])?;
    let fixture = load(&args[1])?;
    if !matches!(
        failure.invoke_for_recovery_check(&init(1), request("INVITE")),
        Err(ProxyFailure::GuestTrap)
    ) {
        bail!("request trap was not eligible");
    }
    if !matches!(
        failure.invoke_for_recovery_check(&init(99), request("INVITE")),
        Err(ProxyFailure::Other)
    ) {
        bail!("initialization trap was eligible");
    }
    if !matches!(failure.invoke_for_recovery_check(&init(0), request("INVITE")), Ok(Err(ref error)) if matches!(error.code, ErrorCode::InvalidInput))
    {
        bail!("guest initialization error was not preserved");
    }
    if !matches!(fixture.invoke_for_recovery_check(&init(1), request("DENY")), Ok(Ok(Decision::Respond(ref reply))) if reply.status == 403)
    {
        bail!("normal denial was not preserved");
    }
    if !matches!(fixture.invoke_for_recovery_check(&init(1), request("STAGE")), Ok(Err(ref error)) if matches!(error.code, ErrorCode::Unauthorized))
    {
        bail!("guest host error was not preserved");
    }
    for method in ["LOOP", "INVALID", "INJECT"] {
        if !matches!(
            fixture.invoke_for_recovery_check(&init(1), request(method)),
            Err(ProxyFailure::Other)
        ) {
            bail!("{method} was not ineligible");
        }
    }
    let mut oversized = request("INVITE");
    oversized.body = vec![0; 65_537];
    if !matches!(
        failure.invoke_for_recovery_check(&init(1), oversized),
        Err(ProxyFailure::Other)
    ) {
        bail!("invalid input was eligible");
    }
    println!(
        "request trap eligible; init trap, exhaustion, invalid input/result ineligible; denials preserved"
    );
    Ok(())
}
