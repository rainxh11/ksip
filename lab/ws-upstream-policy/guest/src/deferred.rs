// The state is a versioned, bounded opaque snapshot. The native owner still
// authorizes the selected binding and rechecks the wait before committing.
#[cfg(deferred_policy)]
fn mobile_uri(uri: &str) -> bool {
    uri.strip_prefix("sip:m-")
        .and_then(|s| s.strip_suffix("@local.sip"))
        .and_then(|s| s.rsplit_once('.'))
        .is_some_and(|(mobile, tenant)| {
            !mobile.is_empty() && !tenant.is_empty()
                && mobile.bytes().chain(tenant.bytes())
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
        })
}
#[cfg(deferred_policy)]
fn state(generation: u64, revision: u64, baseline: u64, uri: &str) -> Option<Vec<u8>> {
    let mut state = b"KSIP\x01".to_vec();
    state.extend_from_slice(&generation.to_le_bytes());
    state.extend_from_slice(&revision.to_le_bytes());
    state.extend_from_slice(&baseline.to_le_bytes());
    state.extend_from_slice(uri.as_bytes());
    (state.len() <= 256).then_some(state)
}
#[cfg(deferred_policy)]
impl exports::ksip::deferred::policy::Guest for Fixture {
    fn admit(input: Admission) -> Option<Continuation> {
        let (generation, schema) = (*INIT.lock().unwrap())?;
        if generation == 0 || generation != input.generation || input.revision == 0
            || !mobile_uri(&input.request_uri) { return None; }
        Some(Continuation {
            schema,
            state: state(generation, input.revision, input.registration_revision, &input.request_uri)?,
        })
    }
    fn resume(input: RegistrationEvent) -> Resolution {
        let Some((generation, schema)) = *INIT.lock().unwrap() else { return Resolution::Deny; };
        let saved = &input.saved.state;
        if generation == 0 || generation != input.generation || input.revision == 0
            || !(1..=30_000).contains(&input.remaining_ms) || input.saved.schema != schema
            || !mobile_uri(&input.request_uri) || saved.len() < 29 || saved.len() > 256 {
            return Resolution::Deny;
        }
        let revision = u64::from_le_bytes(saved[13..21].try_into().unwrap());
        let baseline = u64::from_le_bytes(saved[21..29].try_into().unwrap());
        if revision == 0 || input.revision < revision || input.registration_revision <= baseline
            || state(generation, revision, baseline, &input.request_uri).as_deref() != Some(saved.as_slice()) {
            return Resolution::Deny;
        }
        Resolution::Append
    }
}
#[cfg(late_fork)]
impl exports::ksip::deferred::late_fork::Guest for Fixture {
    fn authorize(input: RegistrationEvent) -> Resolution {
        if !matches!(input.cause, exports::ksip::deferred::policy::Trigger::Registration) {
            return Resolution::Deny;
        }
        <Self as exports::ksip::deferred::policy::Guest>::resume(input)
    }
}
#[cfg(live_fork)]
impl exports::ksip::deferred::live_fork::Guest for Fixture {
    fn authorize(input: Admission) -> Resolution {
        let Some((generation, _)) = *INIT.lock().unwrap() else { return Resolution::Deny; };
        if generation == 0 || generation != input.generation || input.revision == 0
            || input.registration_revision == 0 || !mobile_uri(&input.request_uri) {
            return Resolution::Deny;
        }
        Resolution::Append
    }
}
