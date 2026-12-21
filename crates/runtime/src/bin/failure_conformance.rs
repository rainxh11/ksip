//! Verify the deliberately trapping INVITE fixture before using it in the lab.
use anyhow::{Result, bail};
use ksip_runtime::{Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("missing component"))?;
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
    let request = Request {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: "sip:bob@sip.lab.invalid".into(),
            source_address: "127.0.0.1:5061".into(),
            listener: "test".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 0,
        },
        headers: vec![],
        body: vec![],
    };
    let error = runtime
        .invoke_for_proxy(&init, request)
        .expect_err("INVITE fixture must trap");
    if error.downcast_ref::<wasmtime::Trap>().is_none() {
        bail!("fixture did not produce a Wasmtime trap");
    }
    println!("INVITE produced Wasmtime trap");
    Ok(())
}
