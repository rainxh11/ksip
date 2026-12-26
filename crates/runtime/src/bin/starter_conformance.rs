//! Verify a starter component through the real host without network effects.
use anyhow::{Context, Result, bail};
use ksip_runtime::{Decision, ErrorCode, Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;

const URI: &str = "sip:100@sip.lab.invalid";
const TARGET: &str = "sip:100@asterisk-a.invalid";
const MAX_COMPONENT: u64 = 8 * 1024 * 1024;

fn request(method: &str, uri: &str) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: uri.into(),
            source_address: "127.0.0.1".into(),
            listener: "test".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 1,
        },
        headers: vec![],
        body: vec![],
    }
}

fn check_status(
    runtime: &Runtime,
    init: &Initialization,
    method: &str,
    uri: &str,
    status: u16,
) -> Result<()> {
    let result = runtime
        .invoke_for_proxy(init, request(method, uri))
        .map_err(|e| anyhow::anyhow!("{method} {uri}: runtime failure: {e:#}"))?;
    if !matches!(result, Ok(Decision::Respond(ref reply)) if reply.status == status) {
        bail!("{method} {uri}: expected reply {status}, got {result:?}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or_else(|| {
        anyhow::anyhow!("usage: starter_conformance --strict|--csharp COMPONENT.wasm")
    })?;
    let csharp = if mode == "--csharp" {
        true
    } else if mode == "--strict" {
        false
    } else {
        bail!("usage: starter_conformance --strict|--csharp COMPONENT.wasm");
    };
    let path = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing component path"))?;
    if args.next().is_some() {
        bail!("expected exactly one component path");
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .with_context(|| format!("opening {}", path.to_string_lossy()))?
        .take(MAX_COMPONENT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| anyhow::anyhow!("reading component: {e:#}"))?;
    if bytes.len() as u64 > MAX_COMPONENT {
        bail!("component exceeds {MAX_COMPONENT} bytes");
    }
    let init = Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema: 1,
    };
    let runtime = if csharp {
        if Runtime::compile(&bytes).is_ok() {
            bail!("strict profile accepted C# component imports");
        }
        let diagnostic = Runtime::compile_csharp_diagnostic(&bytes)
            .map_err(|e| anyhow::anyhow!("compile C# diagnostic profile: {e:#}"))?;
        let denied = diagnostic.invoke_for_proxy(&init, request("INVITE", URI));
        if denied.is_ok() {
            bail!("C# diagnostic profile permitted proxy invocation: {denied:?}");
        }
        Runtime::compile_csharp_proxy(&bytes)
            .map_err(|e| anyhow::anyhow!("compile C# proxy profile: {e:#}"))?
    } else {
        Runtime::compile(&bytes).map_err(|e| anyhow::anyhow!("compile strict component: {e:#}"))?
    };
    let initialized = runtime
        .validate(&init)
        .map_err(|e| anyhow::anyhow!("component initialization trapped: {e:#}"))?;
    if let Err(error) = initialized {
        bail!("component initialization rejected: {error:?}");
    }
    let invalid = Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema: 0,
    };
    let rejected = runtime
        .validate(&invalid)
        .map_err(|e| anyhow::anyhow!("invalid initialization trapped: {e:#}"))?;
    if !matches!(rejected, Err(ref error) if matches!(error.code, ErrorCode::InvalidInput)) {
        bail!("invalid initialization was not rejected: {rejected:?}");
    }
    check_status(&runtime, &init, "OPTIONS", URI, 200)?;
    let relay = runtime
        .invoke_for_proxy(&init, request("INVITE", URI))
        .map_err(|e| anyhow::anyhow!("INVITE relay runtime failure: {e:#}"))?;
    if !matches!(relay, Ok(Decision::Relay(ref target)) if target.uri == TARGET && target.listener.is_none())
    {
        bail!("expected relay to {TARGET}, got {relay:?}");
    }
    for method in ["ACK", "CANCEL"] {
        let result = runtime
            .invoke_for_proxy(&init, request(method, URI))
            .map_err(|e| anyhow::anyhow!("{method} runtime failure: {e:#}"))?;
        if !matches!(result, Ok(Decision::Drop)) {
            bail!("expected {method} drop, got {result:?}");
        }
    }
    check_status(&runtime, &init, "INVITE", "sip:101@sip.lab.invalid", 405)?;
    check_status(&runtime, &init, "MESSAGE", URI, 405)?;
    let denied = runtime.invoke(&init, request("INVITE", URI));
    if denied.is_ok() {
        bail!("restricted profile accepted relay: {denied:?}");
    }
    if csharp {
        for protocol in [
            Transport::Tcp,
            Transport::Tls,
            Transport::Ws,
            Transport::Wss,
        ] {
            let mut input = request("INVITE", URI);
            input.metadata.protocol = protocol;
            if runtime.invoke_for_proxy(&init, input).is_ok() {
                bail!("C# proxy accepted non-UDP transport");
            }
        }
        if runtime
            .propose_edited_relay(&init, request("INVITE", URI), |_, _| true)
            .is_ok()
        {
            bail!("C# profile permitted staged edits");
        }
    } else {
        let denied = runtime
            .propose_edited_relay(&init, request("INVITE", URI), |_, _| false)
            .map_err(|e| anyhow::anyhow!("denied proposal trapped: {e:#}"))?;
        match denied {
            Err(error) if matches!(error.code, ErrorCode::Unauthorized) => {}
            Err(error) => bail!("expected unauthorized proposal, got {error:?}"),
            Ok(_) => bail!("unauthorized proposal exposed a request and staged edits"),
        }
        let (target, edited) = runtime
            .propose_edited_relay(&init, request("INVITE", URI), |uri, target| {
                uri == URI && target.uri == TARGET
            })
            .map_err(|e| anyhow::anyhow!("authorized proposal trapped: {e:#}"))?
            .map_err(|error| anyhow::anyhow!("authorized proposal rejected: {error:?}"))?;
        if target.uri != TARGET
            || target.listener.is_some()
            || edited.metadata.method != "INVITE"
            || edited.metadata.request_uri != URI
            || edited.metadata.source_address != "127.0.0.1"
            || edited.metadata.listener != "test"
            || !matches!(edited.metadata.protocol, Transport::Udp)
            || edited.metadata.transaction_id.is_some()
            || edited.metadata.revision != 1
            || !edited.headers.is_empty()
            || !edited.body.is_empty()
        {
            bail!("authorized proposal contained unexpected staged edits or target");
        }
    }
    check_status(&runtime, &init, "OPTIONS", URI, 200)
        .map_err(|e| anyhow::anyhow!("recovery after denied call: {e:#}"))?;
    println!(
        "starter component passed initialization, decisions, restrictions and denial recovery (UDP revision 1)"
    );
    Ok(())
}
