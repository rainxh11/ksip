//! Check that test-only guest fixture methods are absent from release artifacts.
use anyhow::{Result, bail};
use ksip_runtime::{Decision, Initialization, Metadata, Request, Runtime, Transport};
use std::io::Read;

fn main() -> Result<()> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    if paths.len() != 2 {
        bail!("usage: production_conformance RUST_COMPONENT GO_COMPONENT");
    }
    for path in paths {
        let mut bytes = Vec::new();
        std::fs::File::open(&path)?
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        let runtime = Runtime::compile(&bytes)?;
        let init = Initialization {
            generation: 1,
            config_json: b"{}".to_vec(),
            config_digest: "test".into(),
            state_schema: 1,
        };
        for (method, expected) in [
            ("OPTIONS", 200),
            ("UNKNOWN", 405),
            ("TRAP", 405),
            ("LOOP", 405),
            ("INVALID", 405),
            ("INJECT", 405),
            ("DENY", 405),
            ("ECHO", 405),
            ("STAGE", 405),
            ("PROTECTED", 405),
        ] {
            let request = Request {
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
            };
            if !matches!(runtime.invoke(&init, request)?, Ok(Decision::Respond(ref reply)) if reply.status == expected)
            {
                bail!("unexpected result for {method}");
            }
        }
        println!(
            "{}: OPTIONS=200, test fixture methods=405",
            path.to_string_lossy()
        );
    }
    Ok(())
}
