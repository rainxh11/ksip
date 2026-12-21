//! Run two independently built guests through the real Wasmtime host.
use anyhow::{Result, bail};
use ksip_runtime::{Decision, Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;

const MAX_COMPONENT: u64 = 8 * 1024 * 1024;

fn main() -> Result<()> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    if paths.len() != 2 {
        bail!("usage: conformance RUST_COMPONENT GO_COMPONENT");
    }
    let artifacts: Vec<Vec<u8>> = paths
        .iter()
        .map(|path| {
            let mut data = Vec::new();
            std::fs::File::open(path)?
                .take(MAX_COMPONENT + 1)
                .read_to_end(&mut data)?;
            if data.len() as u64 > MAX_COMPONENT {
                bail!("component too large");
            }
            Ok(data)
        })
        .collect::<Result<_>>()?;
    if artifacts[0] == artifacts[1] {
        bail!("guest artifacts are identical");
    }
    for (path, artifact) in paths.iter().zip(&artifacts) {
        let runtime = Runtime::compile(artifact)?;
        assert_status(&runtime, "OPTIONS", 200)?;
        assert_status(&runtime, "UNKNOWN", 405)?;
        let error = runtime
            .invoke(&init(1), request("TRAP"))
            .expect_err("TRAP must produce a runtime trap");
        if error.downcast_ref::<wasmtime::Trap>().is_none() {
            bail!("TRAP did not produce a Wasmtime trap: {error:#}");
        }
        assert_status(&runtime, "OPTIONS", 200)?;
        let init_error = runtime.invoke(&init(0), request("OPTIONS"))?;
        if !matches!(init_error, Err(ref e) if matches!(e.code, ksip_runtime::ErrorCode::InvalidInput))
        {
            bail!("invalid initialization did not produce invalid-input: {init_error:?}");
        }
        println!(
            "{}: OPTIONS=200 UNKNOWN=405 TRAP=trap recovery=200 invalid-init=invalid-input",
            path.to_string_lossy()
        );
    }
    Ok(())
}

fn assert_status(runtime: &Runtime, method: &str, expected: u16) -> Result<()> {
    let result = runtime.invoke(&init(1), request(method))?;
    match result {
        Ok(Decision::Respond(reply)) if reply.status == expected => Ok(()),
        other => bail!("unexpected {method} result: {other:?}"),
    }
}

fn init(state_schema: u32) -> Initialization {
    Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "test".into(),
        state_schema,
    }
}

fn request(method: &str) -> Request {
    Request {
        metadata: Metadata {
            method: method.into(),
            request_uri: "sip:test.invalid".into(),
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
