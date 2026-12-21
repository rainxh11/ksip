//! Validate the synthetic location policy through the real Wasmtime host.
use anyhow::{Result, bail};
use ksip_runtime::{Decision, Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;

fn read_component(path: &std::ffi::OsStr) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 {
        bail!("component too large");
    }
    Ok(bytes)
}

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
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    if paths.len() != 2 {
        bail!("usage: location_conformance LOCATION_COMPONENT TRAP_FIXTURE");
    }
    let runtime = Runtime::compile(&read_component(&paths[0])?)?;
    let init = Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema: 1,
    };
    for (uri, expected) in [
        ("sip:alice@sip.lab.invalid", "sip:alice@location.invalid"),
        ("sip:bob@sip.lab.invalid", "sip:bob@location.invalid"),
    ] {
        if runtime.invoke(&init, request("INVITE", uri)).is_ok() {
            bail!("default profile accepted a relay for {uri}");
        }
        if !matches!(runtime.invoke_for_proxy(&init, request("INVITE", uri))?, Ok(Decision::Relay(ref target)) if target.uri == expected && target.listener.is_none())
        {
            bail!("location policy did not return the same user for {uri}");
        }
    }
    for (method, uri) in [
        ("INVITE", "sip:mallory@sip.lab.invalid"),
        ("INVITE", "sip:alice@other.invalid"),
        ("INVITE", "sip:alice@sip.lab.invalid;transport=udp"),
        ("INVITE", "sip:Alice@sip.lab.invalid"),
        ("BYE", "sip:bob@sip.lab.invalid"),
        ("TRAP", "sip:alice@sip.lab.invalid"),
    ] {
        if !matches!(runtime.invoke_for_proxy(&init, request(method, uri))?, Ok(Decision::Respond(ref reply)) if reply.status == 403)
        {
            bail!("location policy did not deny {method} {uri}");
        }
    }
    let trap_runtime = Runtime::compile(&read_component(&paths[1])?)?;
    let trap = trap_runtime
        .invoke_for_proxy(&init, request("TRAP", "sip:alice@sip.lab.invalid"))
        .expect_err("guest trap must fail the invocation rather than yield a relay");
    if trap.downcast_ref::<wasmtime::Trap>().is_none() {
        bail!("guest failure was not a Wasmtime trap");
    }
    println!(
        "same-user location proposals, default-profile denial, invalid-target denials and trap failure passed"
    );
    Ok(())
}
