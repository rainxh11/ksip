//! Run two independently built guests through the real Wasmtime host.
use anyhow::{Result, bail};
use ksip_runtime::{Decision, Header, Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;

const MAX_COMPONENT: u64 = 8 * 1024 * 1024;

fn main() -> Result<()> {
    let mut paths: Vec<_> = std::env::args_os().skip(1).collect();
    let phase2 = paths.first().is_some_and(|p| p == "--phase2");
    let csharp = paths.first().is_some_and(|p| p == "--csharp");
    if phase2 || csharp {
        paths.remove(0);
    }
    if paths.len() != if csharp { 1 } else { 2 } {
        bail!("usage: conformance [--phase2] RUST_COMPONENT GO_COMPONENT | --csharp COMPONENT");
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
    if !csharp && artifacts[0] == artifacts[1] {
        bail!("guest artifacts are identical");
    }
    for (path, artifact) in paths.iter().zip(&artifacts) {
        let runtime = if csharp {
            if Runtime::compile(artifact).is_ok() {
                bail!("default profile must reject C# clock imports");
            }
            Runtime::compile_csharp_diagnostic(artifact)?
        } else {
            Runtime::compile(artifact)?
        };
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
        if phase2 {
            if !matches!(runtime.validate(&init(1))?, Ok(())) {
                bail!("startup validation failed");
            }
            if !matches!(runtime.validate(&init(0))?, Err(ref e) if matches!(e.code, ksip_runtime::ErrorCode::InvalidInput))
            {
                bail!("startup invalid initialization accepted");
            }
            assert_status(&runtime, "DENY", 403)?;
            assert_status(&runtime, "ECHO", 403)?;
            let mut echo = request("ECHO");
            echo.headers.push(Header {
                name: "x-ksip-test".into(),
                value: b"no".to_vec(),
            });
            echo.headers.push(Header {
                name: "X-Ksip-Test".into(),
                value: b"yes".to_vec(),
            });
            if !matches!(runtime.invoke(&init(1), echo)?, Ok(Decision::Respond(ref r)) if r.status == 202)
            {
                bail!("repeated headers not returned");
            }
            if !matches!(runtime.invoke_with_edits(&init(1), request("STAGE"))?, Ok(Decision::Respond(ref r)) if r.status == 202)
            {
                bail!("staged read failed");
            }
            if !matches!(runtime.invoke(&init(1), request("STAGE"))?, Err(ref e) if matches!(e.code, ksip_runtime::ErrorCode::Unauthorized))
            {
                bail!("default edit not denied");
            }
            if !matches!(runtime.invoke_with_edits(&init(1), request("PROTECTED"))?, Ok(Decision::Respond(ref r)) if r.status == 403)
            {
                bail!("protected header edit not denied");
            }
            for method in ["INVALID", "INJECT"] {
                if runtime.invoke(&init(1), request(method)).is_ok() {
                    bail!("invalid reply accepted: {method}");
                }
            }
            let start = std::time::Instant::now();
            if runtime.invoke(&init(1), request("LOOP")).is_ok()
                || start.elapsed() > std::time::Duration::from_secs(2)
            {
                bail!("infinite loop was not bounded");
            }
            assert_status(&runtime, "OPTIONS", 200)?;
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
