//! Exercise conservative recovery classification against real guest components.
use anyhow::{Result, bail};
use ksip_runtime::{
    Admission, Continuation, Decision, ErrorCode, Initialization, Metadata, ProxyFailure,
    RegistrationEvent, Request, Resolution, Runtime, Transport, Trigger,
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
fn deferred(directory: &std::ffi::OsStr) -> Result<()> {
    let directory = std::path::Path::new(directory);
    let legacy = load(directory.join("allow.wasm").as_os_str())?;
    if legacy.has_deferred_policy() {
        bail!("legacy generation unexpectedly exports deferred policy");
    }
    for name in [
        "allow",
        "typed-allow",
        "typed-deny",
        "typed-trap",
        "typed-reject",
        "typed-oversize",
        "typed-schema",
    ] {
        let runtime = load(directory.join(format!("{name}.wasm")).as_os_str())?;
        if name != "allow" && !runtime.has_deferred_policy() {
            bail!("{name} lacks deferred policy");
        }
        for phase in ["pbx-offline", "pbx-inbound"] {
            let mut input = request("INVITE");
            input.metadata.request_uri = "sip:m-alice.blue@local.sip".into();
            input.metadata.source_address.clear();
            input.metadata.listener = phase.into();
            input.metadata.revision = if phase == "pbx-offline" { 1 } else { 2 };
            if !matches!(runtime.invoke_for_recovery_check(&init(1), input), Ok(Ok(Decision::Relay(target))) if target.uri == "sip:m-alice.blue@local.sip" && target.listener.is_none())
            {
                bail!("{name} did not grant normal routing for {phase}");
            }
        }
    }
    let admission = Admission {
        generation: 1,
        request_uri: "sip:m-alice.blue@local.sip".into(),
        revision: 1,
        registration_revision: 7,
    };
    let allow = load(directory.join("typed-allow.wasm").as_os_str())?;
    if !allow.has_deferred_policy() {
        bail!("typed generation lacks deferred policy");
    }
    let saved = allow
        .admit_deferred(&init(1), &admission)?
        .ok_or_else(|| anyhow::anyhow!("typed admission refused"))?;
    let event = |state: Vec<u8>, schema: u32, generation: u64, cause| RegistrationEvent {
        generation,
        request_uri: admission.request_uri.clone(),
        revision: 2,
        registration_revision: 8,
        cause,
        remaining_ms: 1000,
        saved: Continuation { schema, state },
    };
    for cause in [Trigger::Wake, Trigger::Registration] {
        if !matches!(
            allow.resume_deferred(
                &init(1),
                &event(saved.state.clone(), saved.schema, 1, cause)
            ),
            Ok(Resolution::Append)
        ) {
            bail!("typed continuation did not approve valid event");
        }
    }
    let deny = load(directory.join("typed-deny.wasm").as_os_str())?;
    if !matches!(
        deny.resume_deferred(
            &init(1),
            &event(saved.state.clone(), saved.schema, 1, Trigger::Registration)
        ),
        Ok(Resolution::Deny)
    ) {
        bail!("typed denial was not preserved");
    }
    let trap = load(directory.join("typed-trap.wasm").as_os_str())?;
    if !matches!(
        trap.resume_deferred(
            &init(1),
            &event(saved.state.clone(), saved.schema, 1, Trigger::Registration),
        ),
        Err(error) if matches!(error.downcast_ref::<wasmtime::Trap>(), Some(wasmtime::Trap::UnreachableCodeReached))
    ) {
        bail!("expected an unreachable instruction in the typed resume guest");
    }
    if !matches!(trap.admit_deferred(&init(1), &admission), Ok(Some(_))) {
        bail!("trapped generation did not recover for a fresh admission");
    }
    if !matches!(
        allow.resume_deferred(
            &init(1),
            &event(saved.state.clone(), saved.schema, 1, Trigger::Registration)
        ),
        Ok(Resolution::Append)
    ) {
        bail!("valid generation did not recover after trap");
    }
    let reject = load(directory.join("typed-reject.wasm").as_os_str())?;
    if !matches!(reject.admit_deferred(&init(1), &admission), Ok(None)) {
        bail!("refused admission was not preserved");
    }
    for name in ["typed-oversize", "typed-schema"] {
        let runtime = load(directory.join(format!("{name}.wasm")).as_os_str())?;
        if runtime.admit_deferred(&init(1), &admission).is_ok() {
            bail!("{name} output was accepted");
        }
    }
    let mut changed = saved.state.clone();
    if changed.is_empty() {
        bail!("fixture returned empty continuation");
    }
    changed[0] ^= 1;
    if !matches!(
        allow.resume_deferred(
            &init(1),
            &event(changed, saved.schema, 1, Trigger::Registration)
        ),
        Ok(Resolution::Deny)
    ) {
        bail!("altered continuation was not denied by guest");
    }
    if allow
        .resume_deferred(
            &init(1),
            &event(saved.state.clone(), saved.schema, 2, Trigger::Registration),
        )
        .is_ok()
    {
        bail!("generation mismatch reached the guest");
    }
    if allow
        .resume_deferred(
            &init(1),
            &event(vec![0; 257], saved.schema, 1, Trigger::Registration),
        )
        .is_ok()
    {
        bail!("oversized continuation input was accepted");
    }
    if allow
        .resume_deferred(
            &init(1),
            &event(
                saved.state.clone(),
                saved.schema + 1,
                1,
                Trigger::Registration,
            ),
        )
        .is_ok()
    {
        bail!("continuation with incompatible schema was accepted");
    }
    let mut invalid_event = event(saved.state.clone(), saved.schema, 1, Trigger::Registration);
    invalid_event.remaining_ms = 0;
    if allow.resume_deferred(&init(1), &invalid_event).is_ok() {
        bail!("expired event was accepted");
    }
    let mut invalid = admission;
    invalid.revision = 0;
    if allow.admit_deferred(&init(1), &invalid).is_ok() {
        bail!("zero revision was accepted");
    }
    invalid.revision = 1;
    invalid.request_uri = "x".repeat(65_537);
    if allow.admit_deferred(&init(1), &invalid).is_ok() {
        bail!("oversized admission input was accepted");
    }
    println!(
        "PASS typed deferred admission, resume, denial, trap, input/output bounds and recovery"
    );
    Ok(())
}
fn late_fork(directory: &std::ffi::OsStr) -> Result<()> {
    let root = std::path::Path::new(directory);
    let config = init(1);
    let admission = Admission {
        generation: 1,
        request_uri: "sip:m-alice.blue@local.sip".into(),
        revision: 1,
        registration_revision: 7,
    };
    for mode in ["allow", "deny", "trap", "base"] {
        let name = if mode == "base" {
            "typed-allow.wasm".to_string()
        } else {
            format!("typed-fork-{mode}.wasm")
        };
        let runtime = load(root.join(name).as_os_str())?;
        if runtime.has_late_fork_policy() != (mode != "base") {
            bail!("unexpected late branch capability for {mode}");
        }
        let mut event = RegistrationEvent {
            generation: 1,
            request_uri: admission.request_uri.clone(),
            revision: 2,
            registration_revision: 8,
            cause: Trigger::Registration,
            remaining_ms: 1000,
            saved: runtime
                .admit_deferred(&config, &admission)?
                .ok_or_else(|| anyhow::anyhow!("initial admission refused"))?,
        };
        if !matches!(
            runtime.resume_deferred(&config, &event)?,
            Resolution::Append
        ) {
            bail!("first registration refused for {mode}");
        }
        event.registration_revision = 9;
        match (mode, runtime.authorize_late_fork(&config, &event)) {
            ("allow", Ok(Resolution::Append))
            | ("deny", Ok(Resolution::Deny))
            | ("base", Err(_)) => {}
            ("trap", Err(e))
                if matches!(
                    e.downcast_ref::<wasmtime::Trap>(),
                    Some(wasmtime::Trap::UnreachableCodeReached)
                ) => {}
            _ => bail!("wrong late branch decision for {mode}"),
        }
        event.cause = Trigger::Wake;
        if runtime.authorize_late_fork(&config, &event).is_ok()
            || !matches!(
                runtime.resume_deferred(&config, &event)?,
                Resolution::Append
            )
        {
            bail!("unexpected wake handling or no recovery for {mode}");
        }
    }
    println!("PASS late registration allow, deny, trap, recovery and absent export");
    Ok(())
}

fn live_fork(directory: &std::ffi::OsStr) -> Result<()> {
    let root = std::path::Path::new(directory);
    let config = init(1);
    let admission = Admission {
        generation: 1,
        request_uri: "sip:m-alice.blue@local.sip".into(),
        revision: 1,
        registration_revision: 7,
    };
    for mode in ["allow", "deny", "trap", "base"] {
        let name = if mode == "base" {
            "typed-fork-allow.wasm".to_string()
        } else {
            format!("typed-live-{mode}.wasm")
        };
        let runtime = load(root.join(name).as_os_str())?;
        if runtime.has_live_fork_policy() != (mode != "base") {
            bail!("unexpected live fork capability for {mode}");
        }
        match (mode, runtime.authorize_live_fork(&config, &admission)) {
            ("allow", Ok(Resolution::Append))
            | ("deny", Ok(Resolution::Deny))
            | ("base", Err(_)) => {}
            ("trap", Err(e))
                if matches!(
                    e.downcast_ref::<wasmtime::Trap>(),
                    Some(wasmtime::Trap::UnreachableCodeReached)
                ) => {}
            _ => bail!("wrong live fork decision for {mode}"),
        }
        if runtime.admit_deferred(&config, &admission)?.is_none() {
            bail!("ordinary admission unavailable after live fork {mode}");
        }
    }
    println!("PASS live fork allow, deny, trap, recovery and absent export");
    Ok(())
}

/// Validate the actual access component, including the private-target build,
/// without opening a socket or printing any configured addresses.
fn access_deferred(path: &std::ffi::OsStr, csharp: bool) -> Result<()> {
    let runtime = if csharp {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if Runtime::compile_csharp_diagnostic(&bytes).is_ok()
            || Runtime::compile_csharp_proxy(&bytes).is_ok()
        {
            bail!("C# access guest unexpectedly accepted by another profile");
        }
        let runtime = Runtime::compile_csharp_access(&bytes)?;
        if !runtime.has_deferred_policy()
            || !runtime.has_late_fork_policy()
            || !runtime.has_live_fork_policy()
        {
            bail!("C# access guest lacks required deferred/fork exports");
        }
        runtime
    } else {
        load(path)?
    };
    let config = init(1);
    let mut admission = Admission {
        generation: 1,
        request_uri: "sip:m-alice.blue@local.sip".into(),
        revision: 3,
        registration_revision: 7,
    };
    if runtime.has_live_fork_policy()
        && !matches!(
            runtime.authorize_live_fork(&config, &admission)?,
            Resolution::Append
        )
    {
        bail!("live mobile pair refused by access guest");
    }
    let saved = runtime
        .admit_deferred(&config, &admission)?
        .ok_or_else(|| anyhow::anyhow!("access guest refused ordinary admission"))?;
    let mut resume = RegistrationEvent {
        generation: 1,
        request_uri: admission.request_uri.clone(),
        revision: 4,
        registration_revision: 8,
        cause: Trigger::Wake,
        remaining_ms: 1_000,
        saved,
    };
    for cause in [Trigger::Wake, Trigger::Registration] {
        resume.cause = cause;
        if runtime.has_late_fork_policy() {
            let result = runtime.authorize_late_fork(&config, &resume);
            if !matches!(
                (cause, result),
                (Trigger::Registration, Ok(Resolution::Append)) | (Trigger::Wake, Err(_))
            ) {
                bail!("unexpected access fork authorization");
            }
        }
        if !matches!(
            runtime.resume_deferred(&config, &resume)?,
            Resolution::Append
        ) {
            bail!("valid mobile continuation was refused");
        }
    }
    let refuse = |event: &RegistrationEvent| -> Result<()> {
        if runtime.has_late_fork_policy()
            && !matches!(
                runtime.authorize_late_fork(&config, event)?,
                Resolution::Deny
            )
        {
            bail!("invalid access fork was allowed");
        }
        if !matches!(runtime.resume_deferred(&config, event)?, Resolution::Deny) {
            bail!("invalid mobile continuation was allowed");
        }
        Ok(())
    };
    resume.registration_revision = 7;
    refuse(&resume)?;
    resume.registration_revision = 8;
    resume.revision = 2;
    refuse(&resume)?;
    resume.revision = 4;
    resume.request_uri = "sip:m-alice.red@local.sip".into();
    refuse(&resume)?;
    resume.request_uri = admission.request_uri.clone();
    resume.saved.state.clear();
    refuse(&resume)?;
    for uri in [
        "sip:alice.blue@local.sip",
        "sip:m-alice@local.sip",
        "sip:m-alice.blue@other.invalid",
    ] {
        admission.request_uri = uri.into();
        if runtime.has_live_fork_policy()
            && !matches!(
                runtime.authorize_live_fork(&config, &admission)?,
                Resolution::Deny
            )
        {
            bail!("live pair allowed outside the qualified mobile namespace");
        }
        if runtime.admit_deferred(&config, &admission)?.is_some() {
            bail!("unexpected access admission outside the qualified mobile namespace");
        }
    }
    println!("PASS access continuation triggers, revisions, identity, namespace and state");
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 {
        bail!(
            "usage: failure_conformance FAILURE_COMPONENT TEST_COMPONENT | --parking DIRECTORY | --deferred DIRECTORY | --late-fork DIRECTORY | --live-fork DIRECTORY | --access-deferred COMPONENT | --csharp-access-deferred COMPONENT"
        );
    }
    if args[0] == "--parking" {
        return parking(&args[1]);
    }
    if args[0] == "--deferred" {
        return deferred(&args[1]);
    }
    if args[0] == "--late-fork" {
        return late_fork(&args[1]);
    }
    if args[0] == "--live-fork" {
        return live_fork(&args[1]);
    }
    if args[0] == "--access-deferred" {
        return access_deferred(&args[1], false);
    }
    if args[0] == "--csharp-access-deferred" {
        return access_deferred(&args[1], true);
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
