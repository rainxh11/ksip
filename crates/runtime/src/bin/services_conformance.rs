//! Exercise real suspend and resume events without performing service I/O.
use anyhow::{Result, bail};
use ksip_runtime::{
    Completion, Decision, ErrorCode, HostError, HttpOutcome, HttpResponse, Initialization,
    Metadata, Request, Runtime, Transport,
};
use std::io::Read;
fn init() -> Initialization {
    Initialization {
        generation: 1,
        config_json: b"{}".to_vec(),
        config_digest: "fixture".into(),
        state_schema: 1,
    }
}
fn request(user: &str) -> Request {
    Request {
        metadata: Metadata {
            method: "INVITE".into(),
            request_uri: format!("sip:{user}@sip.lab.invalid"),
            source_address: "127.0.0.1:5061".into(),
            listener: "test".into(),
            protocol: Transport::Udp,
            transaction_id: None,
            revision: 1,
        },
        headers: vec![],
        body: vec![],
    }
}
fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: services_conformance COMPONENT"))?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let runtime = Runtime::compile(&bytes)?;
    for (user, service) in [
        ("100", "route-rest"),
        ("101", "route-postgres"),
        ("102", "route-mariadb"),
    ] {
        if runtime.invoke_for_proxy(&init(), request(user)).is_ok() {
            bail!("default proxy profile accepted suspend");
        }
        let suspended = match runtime.invoke_for_services(&init(), request(user), None)? {
            Ok(Decision::Suspend(value)) => value,
            _ => bail!("expected service suspension"),
        };
        if suspended.operation.service != service
            || suspended.operation.path != format!("/route/{user}")
        {
            bail!("wrong service proposal");
        }
        let completion = |outcome| Completion {
            operation_id: "operation-1".into(),
            continuation: suspended.continuation.clone(),
            outcome,
        };
        let allow = runtime.invoke_for_services(
            &init(),
            request(user),
            Some(completion(HttpOutcome::Success(HttpResponse {
                status: 200,
                body: b"allow".to_vec(),
            }))),
        )?;
        if !matches!(allow, Ok(Decision::Relay(ref target)) if target.uri == format!("sip:{user}@asterisk-a.invalid"))
        {
            bail!("allow did not produce expected relay");
        }
        let deny = runtime.invoke_for_services(
            &init(),
            request(user),
            Some(completion(HttpOutcome::Success(HttpResponse {
                status: 200,
                body: b"deny".to_vec(),
            }))),
        )?;
        if !matches!(deny, Ok(Decision::Respond(ref reply)) if reply.status == 403) {
            bail!("deny did not remain denial");
        }
        let failure = runtime.invoke_for_services(
            &init(),
            request(user),
            Some(completion(HttpOutcome::Failure(HostError {
                code: ErrorCode::Unavailable,
                detail: "redacted".into(),
            }))),
        )?;
        if !matches!(failure, Ok(Decision::Respond(ref reply)) if reply.status == 503) {
            bail!("service failure not handled");
        }
        let mut wrong = completion(HttpOutcome::Success(HttpResponse {
            status: 200,
            body: b"allow".to_vec(),
        }));
        wrong.continuation = b"different".to_vec();
        let resumed = runtime.invoke_for_services(&init(), request(user), Some(wrong))?;
        if !matches!(resumed, Ok(Decision::Respond(ref reply)) if reply.status == 503) {
            bail!("wrong continuation accepted");
        }
        let oversized = completion(HttpOutcome::Success(HttpResponse {
            status: 200,
            body: vec![0; 1025],
        }));
        if runtime
            .invoke_for_services(&init(), request(user), Some(oversized))
            .is_ok()
        {
            bail!("oversized completion accepted");
        }
    }
    if runtime
        .invoke_for_services(&init(), request("109"), None)
        .is_ok()
    {
        bail!("invalid service accepted");
    }
    let initial_chain = match runtime.invoke_for_services(&init(), request("110"), None)? {
        Ok(Decision::Suspend(value)) => value,
        _ => bail!("chain fixture did not suspend initially"),
    };
    let completion = Completion {
        operation_id: "operation-chain".into(),
        continuation: initial_chain.continuation,
        outcome: HttpOutcome::Success(HttpResponse {
            status: 200,
            body: b"allow".to_vec(),
        }),
    };
    if runtime
        .invoke_for_services(&init(), request("110"), Some(completion))
        .is_ok()
    {
        bail!("chained suspension accepted");
    }
    println!(
        "three service suspensions and fresh-store allow/deny/failure completions passed; default, invalid service and chained suspend denied"
    );
    Ok(())
}
