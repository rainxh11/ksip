//! Exercise a real proxy fixture without performing network effects.
use anyhow::{Result, bail};
use ksip_runtime::{Decision, Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;

fn request(method: &str, uri: &str) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: uri.into(),
            source_address: "127.0.0.1".into(),
            listener: "test".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 0,
        },
        headers: vec![],
        body: vec![],
    }
}

fn csharp_proxy(bytes: &[u8], init: &Initialization) -> Result<()> {
    if Runtime::compile(bytes).is_ok() {
        bail!("strict host accepted clock imports");
    }
    let uri = "sip:100@sip.lab.invalid";
    let diagnostic = Runtime::compile_csharp_diagnostic(bytes)?;
    if !matches!(diagnostic.validate(init)?, Ok(()))
        || diagnostic
            .invoke_for_proxy(init, request("INVITE", uri))
            .is_ok()
    {
        bail!("diagnostic host did not confine the guest to local responses");
    }
    drop(diagnostic);
    let runtime = Runtime::compile_csharp_proxy(bytes)?;
    if !matches!(runtime.validate(init)?, Ok(())) {
        bail!("proxy initialization failed");
    }
    let invalid = Initialization {
        generation: 1,
        config_json: vec![],
        config_digest: "test".into(),
        state_schema: 0,
    };
    if !matches!(runtime.validate(&invalid)?, Err(ref e) if matches!(e.code, ksip_runtime::ErrorCode::InvalidInput))
    {
        bail!("bad initialization was not rejected");
    }
    for protocol in [
        Transport::Tcp,
        Transport::Tls,
        Transport::Ws,
        Transport::Wss,
    ] {
        let mut input = request("INVITE", uri);
        input.metadata.protocol = protocol;
        if runtime.invoke_for_proxy(init, input).is_ok() {
            bail!("C# proxy accepted non-UDP transport");
        }
    }
    if runtime.invoke(init, request("INVITE", uri)).is_ok()
        || runtime
            .invoke_with_edits(init, request("OPTIONS", uri))
            .is_ok()
        || runtime
            .propose_edited_relay(init, request("INVITE", uri), |_, _| true)
            .is_ok()
        || runtime
            .invoke_for_services(init, request("OPTIONS", uri), None)
            .is_ok()
        || runtime.invoke_for_proxy(init, request("ACK", uri)).is_ok()
    {
        bail!("C# invocation escaped the requested capability");
    }
    for (method, target, status) in [
        ("OPTIONS", uri, 200),
        ("INVITE", "sip:100@other.invalid", 403),
        ("INVITE", "sip:103@sip.lab.invalid", 403),
        ("INVITE", "sip:111@sip.lab.invalid;transport=udp", 403),
        ("TRAP", uri, 403),
        ("UNKNOWN", uri, 403),
    ] {
        if !matches!(runtime.invoke_for_proxy(init, request(method, target))?, Ok(Decision::Respond(ref r)) if r.status == status)
        {
            bail!("unexpected C# policy reply for {method} {target}");
        }
    }
    for (user, domain) in [
        ("100", "asterisk-a.invalid"),
        ("101", "asterisk-a.invalid"),
        ("102", "asterisk-a.invalid"),
        ("110", "serial.invalid"),
        ("111", "parallel.invalid"),
        ("112", "redirect.invalid"),
    ] {
        let input = request("INVITE", &format!("sip:{user}@sip.lab.invalid"));
        if !matches!(runtime.invoke_for_proxy(init,input)?, Ok(Decision::Relay(ref t)) if t.uri == format!("sip:{user}@{domain}") && t.listener.is_none())
        {
            bail!("unexpected C# relay target for {user}");
        }
    }
    println!(
        "C# UDP proxy passed 6 relay targets, 6 replies, import, initialization and invocation restrictions"
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).peekable();
    let csharp = args.peek().is_some_and(|arg| arg == "--csharp");
    if csharp {
        args.next();
    }
    let Some(path) = args.next() else {
        bail!("usage: proxy_conformance COMPONENT [TRAP_COMPONENT] | --csharp COMPONENT");
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let init = Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema: 1,
    };
    if csharp {
        if args.next().is_some() {
            bail!("expected one C# proxy component");
        }
        return csharp_proxy(&bytes, &init);
    }
    let runtime = Runtime::compile(&bytes)?;
    let uri = "sip:100@sip.lab.invalid";
    if runtime.invoke(&init, request("INVITE", uri)).is_ok() {
        bail!("default profile accepted relay");
    }
    if runtime
        .invoke_with_edits(&init, request("INVITE", uri))
        .is_ok()
    {
        bail!("edits profile accepted relay");
    }
    if !matches!(runtime.invoke_for_proxy(&init, request("INVITE", uri))?, Ok(Decision::Relay(ref target)) if target.uri == "sip:100@asterisk-a.invalid" && target.listener.is_none())
    {
        bail!("proxy did not produce expected target");
    }
    let proposed =
        runtime.propose_edited_relay(&init, request("INVITE", uri), |request_uri, target| {
            request_uri == uri && target.uri == "sip:100@asterisk-a.invalid"
        })?;
    if !matches!(proposed, Ok((ref target, ref edited)) if target.uri == "sip:100@asterisk-a.invalid" && edited.metadata.request_uri == uri)
    {
        bail!("authorized relay proposal was not returned");
    }
    if !matches!(runtime.propose_edited_relay(&init, request("INVITE", uri), |_, _| false)?, Err(ref error) if matches!(error.code, ksip_runtime::ErrorCode::Unauthorized))
    {
        bail!("relay proposal bypassed native authorization");
    }
    if runtime
        .invoke_for_proxy(&init, request("ACK", "sip:other@sip.lab.invalid"))
        .is_ok()
    {
        bail!("guest reply to ACK accepted");
    }
    for (source, expected) in [
        ("sip:110@sip.lab.invalid", "sip:110@serial.invalid"),
        ("sip:111@sip.lab.invalid", "sip:111@parallel.invalid"),
        ("sip:112@sip.lab.invalid", "sip:112@redirect.invalid"),
    ] {
        if !matches!(runtime.invoke_for_proxy(&init, request("INVITE", source))?, Ok(Decision::Relay(ref target)) if target.uri == expected && target.listener.is_none())
        {
            bail!("proxy did not propose expected logical target for {source}");
        }
        if runtime.invoke(&init, request("INVITE", source)).is_ok() {
            bail!("default profile accepted logical relay for {source}");
        }
    }
    if !matches!(runtime.invoke_for_proxy(&init, request("INVITE", "sip:other@sip.lab.invalid"))?, Ok(Decision::Respond(ref reply)) if reply.status == 403)
    {
        bail!("unknown target was not denied");
    }
    if let Some(trap_path) = args.next() {
        let mut trap_bytes = Vec::new();
        std::fs::File::open(trap_path)?
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut trap_bytes)?;
        let trap_runtime = Runtime::compile(&trap_bytes)?;
        if !matches!(trap_runtime.propose_edited_relay(&init, request("STAGE", uri), |_, _| true)?, Err(ref error) if matches!(error.code, ksip_runtime::ErrorCode::InvalidPhase))
        {
            bail!("non-relay outcome returned staged edits");
        }
        if !matches!(trap_runtime.propose_edited_relay(&init, request("PROTECTED", uri), |_, _| true)?, Err(ref error) if matches!(error.code, ksip_runtime::ErrorCode::InvalidInput))
        {
            bail!("rejected edit did not poison the proposal");
        }
        if trap_runtime
            .propose_edited_relay(&init, request("TRAP", uri), |_, _| true)
            .is_ok()
        {
            bail!("guest trap returned staged edits");
        }
        let error = trap_runtime
            .invoke_for_proxy(&init, request("TRAP", uri))
            .expect_err("guest TRAP must fail");
        if error.downcast_ref::<wasmtime::Trap>().is_none() {
            bail!("guest failure was not a Wasmtime trap");
        }
    }
    println!(
        "valid single and logical service relay proposals accepted; default profiles and unknown target denied"
    );
    Ok(())
}
