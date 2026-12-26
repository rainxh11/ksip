//! Typed, optional deferred-policy export. Native code retains all authority.
use super::*;
use wasmtime::component::InstancePre;

pub(super) mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/deferred",
        world: "deferred-policy",
    });
}
pub use bindings::exports::ksip::deferred::policy::{
    Admission, Continuation, RegistrationEvent, Resolution, Trigger,
};

const EXPORT: &str = "ksip:deferred/policy@0.1.0";

pub(super) fn inspect(
    component: &Component,
    engine: &Engine,
    pre: &InstancePre<State>,
    profile: Profile,
) -> Result<Option<bindings::DeferredPolicyIndices>> {
    let ty = component.component_type();
    let mut found = false;
    for (name, _) in ty.exports(engine) {
        if name.starts_with("ksip:deferred/") {
            if name != EXPORT || found || profile != Profile::Strict {
                bail!("unsupported deferred policy export");
            }
            found = true;
        }
    }
    if found {
        Ok(Some(bindings::DeferredPolicyIndices::new(pre)?))
    } else {
        Ok(None)
    }
}

fn valid_common(init: &Initialization, generation: u64, uri: &str, revision: u64) -> bool {
    generation != 0
        && generation == init.generation
        && revision != 0
        && valid_relay(&Target {
            uri: uri.to_owned(),
            listener: None,
        })
        && init_size(init) <= MAX_INPUT
}
fn valid_continuation(init: &Initialization, saved: &Continuation) -> bool {
    saved.schema == init.state_schema && saved.state.len() <= 256
}

impl Runtime {
    /// Whether the strict router exports the supported deferred policy.
    pub fn has_deferred_policy(&self) -> bool {
        self.deferred.is_some()
    }

    fn deferred_instance(
        &self,
        init: &Initialization,
    ) -> Result<(Store<State>, bindings::DeferredPolicy)> {
        let indices = self
            .deferred
            .as_ref()
            .ok_or_else(|| wasmtime::format_err!("deferred policy unavailable"))?;
        let mut store = self.store(empty_request(), false)?;
        let instance = self.pre.instance_pre().instantiate(&mut store)?;
        let router = super::bindings::Router::new(&mut store, &instance)?;
        let policy = indices.load(&mut store, &instance)?;
        if let Err(error) = router.call_initialize(&mut store, init)? {
            if error.detail.len() > 1024 {
                bail!("guest error detail too large");
            }
            bail!("deferred policy initialization failed");
        }
        Ok((store, policy))
    }

    /// Ask the guest to admit a wait. The caller must authorize and commit it.
    pub fn admit_deferred(
        &self,
        init: &Initialization,
        input: &Admission,
    ) -> Result<Option<Continuation>> {
        if !valid_common(init, input.generation, &input.request_uri, input.revision) {
            bail!("invalid deferred admission");
        }
        let (mut store, policy) = self.deferred_instance(init)?;
        let result = policy
            .ksip_deferred_policy()
            .call_admit(&mut store, input)?;
        if result
            .as_ref()
            .is_some_and(|saved| !valid_continuation(init, saved))
        {
            bail!("invalid deferred continuation");
        }
        Ok(result)
    }

    /// Ask the pinned guest to evaluate a registration. The caller revalidates
    /// transaction and binding revisions before committing any branch.
    pub fn resume_deferred(
        &self,
        init: &Initialization,
        input: &RegistrationEvent,
    ) -> Result<Resolution> {
        if !valid_common(init, input.generation, &input.request_uri, input.revision)
            || input.registration_revision == 0
            || !(1..=30_000).contains(&input.remaining_ms)
            || !valid_continuation(init, &input.saved)
        {
            bail!("invalid deferred registration event");
        }
        let (mut store, policy) = self.deferred_instance(init)?;
        policy.ksip_deferred_policy().call_resume(&mut store, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn init() -> Initialization {
        Initialization {
            generation: 4,
            config_json: vec![],
            config_digest: String::new(),
            state_schema: 0,
        }
    }
    #[test]
    fn bounds_and_schema_include_zero() {
        let i = init();
        assert!(valid_common(&i, 4, "sip:a@example.invalid", 1));
        assert!(!valid_common(&i, 0, "sip:a@example.invalid", 1));
        assert!(!valid_common(&i, 5, "sip:a@example.invalid", 1));
        assert!(!valid_common(&i, 4, "sip:a@example.invalid", 0));
        assert!(!valid_common(&i, 4, "sip:a@example.invalid\r\nX:y", 1));
        assert!(valid_continuation(
            &i,
            &Continuation {
                schema: 0,
                state: vec![1; 256]
            }
        ));
        assert!(!valid_continuation(
            &i,
            &Continuation {
                schema: 1,
                state: vec![]
            }
        ));
        assert!(!valid_continuation(
            &i,
            &Continuation {
                schema: 0,
                state: vec![1; 257]
            }
        ));
    }
    #[test]
    fn unsupported_and_malformed_deferred_exports_are_rejected() {
        let engine = Engine::default();
        for export in ["ksip:deferred/policy@0.2.0", EXPORT] {
            let wat = format!(
                r#"(component (core module $m) (core instance $i (instantiate $m)) (instance $e) (export "{export}" (instance $e)))"#
            );
            let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
            let linker = Linker::<State>::new(&engine);
            let pre = linker.instantiate_pre(&component).unwrap();
            assert!(inspect(&component, &engine, &pre, Profile::Strict).is_err());
            assert!(inspect(&component, &engine, &pre, Profile::CsharpDiagnostic).is_err());
        }
    }
}
