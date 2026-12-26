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

fn main() -> Result<()> {
    let Some(path) = std::env::args_os().nth(1) else {
        bail!("usage: proxy_conformance COMPONENT");
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let runtime = Runtime::compile(&bytes)?;
    let init = Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema: 1,
    };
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
    if let Some(trap_path) = std::env::args_os().nth(2) {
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
