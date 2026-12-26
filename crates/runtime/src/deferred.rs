//! Typed, optional deferred-policy export. Native code retains all authority.
use super::*;
use wasmtime::component::{ComponentExportIndex, InstancePre};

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
const LATE_FORK_EXPORT: &str = "ksip:deferred/late-fork@0.1.0";
const LIVE_FORK_EXPORT: &str = "ksip:deferred/live-fork@0.1.0";

pub(super) fn inspect(
    component: &Component,
    engine: &Engine,
    pre: &InstancePre<State>,
    profile: Profile,
) -> Result<(
    Option<bindings::DeferredPolicyIndices>,
    Option<ComponentExportIndex>,
    Option<ComponentExportIndex>,
)> {
    let ty = component.component_type();
    let mut found = false;
    let mut late_fork = false;
    let mut live_fork = false;
    for (name, _) in ty.exports(engine) {
        if name.starts_with("ksip:deferred/") {
            if !matches!(profile, Profile::Strict | Profile::CsharpAccess) {
                bail!("unsupported deferred policy export");
            }
            match name {
                EXPORT if !found => found = true,
                LATE_FORK_EXPORT if !late_fork => late_fork = true,
                LIVE_FORK_EXPORT if !live_fork => live_fork = true,
                _ => bail!("unsupported deferred policy export"),
            }
        }
    }
    if profile == Profile::CsharpAccess && !(found && late_fork && live_fork) {
        bail!("C# access requires deferred, late-fork and live-fork exports");
    }
    if late_fork && !found {
        bail!("late-fork requires deferred policy");
    }
    if live_fork && (!found || !late_fork) {
        bail!("live-fork requires deferred and late-fork policy");
    }
    if found {
        // For nested interfaces the generated indices check names at staging
        // but defer signature checks until load. A bad replacement must never
        // displace a working router, even when no mobile calls are pending.
        let index = component
            .get_export_index(None, EXPORT)
            .ok_or_else(|| wasmtime::format_err!("missing deferred policy"))?;
        let callback = |name: &str| {
            let Some((wasmtime::component::types::ComponentItem::ComponentFunc(func), _)) =
                component.get_export(Some(&index), name)
            else {
                bail!("missing deferred policy callback");
            };
            Ok(func)
        };
        let ty = pre.instance_type();
        callback("admit")?.typecheck::<(&Admission,), (Option<Continuation>,)>(&ty)?;
        callback("resume")?.typecheck::<(&RegistrationEvent,), (Resolution,)>(&ty)?;
        let late_fork_index = if late_fork {
            Some(inspect_late_fork(component, pre)?)
        } else {
            None
        };
        let live_fork_index = if live_fork {
            Some(inspect_live_fork(component, pre)?)
        } else {
            None
        };
        Ok((
            Some(bindings::DeferredPolicyIndices::new(pre)?),
            late_fork_index,
            live_fork_index,
        ))
    } else {
        Ok((None, None, None))
    }
}

fn inspect_live_fork(
    component: &Component,
    pre: &InstancePre<State>,
) -> Result<ComponentExportIndex> {
    let interface = component
        .get_export_index(None, LIVE_FORK_EXPORT)
        .ok_or_else(|| wasmtime::format_err!("missing live-fork policy"))?;
    let Some((wasmtime::component::types::ComponentItem::ComponentFunc(func), index)) =
        component.get_export(Some(&interface), "authorize")
    else {
        bail!("missing live-fork callback");
    };
    func.typecheck::<(&Admission,), (Resolution,)>(&pre.instance_type())?;
    Ok(index)
}

fn inspect_late_fork(
    component: &Component,
    pre: &InstancePre<State>,
) -> Result<ComponentExportIndex> {
    let interface = component
        .get_export_index(None, LATE_FORK_EXPORT)
        .ok_or_else(|| wasmtime::format_err!("missing late-fork policy"))?;
    let Some((wasmtime::component::types::ComponentItem::ComponentFunc(func), index)) =
        component.get_export(Some(&interface), "authorize")
    else {
        bail!("missing late-fork callback");
    };
    func.typecheck::<(&RegistrationEvent,), (Resolution,)>(&pre.instance_type())?;
    Ok(index)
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
fn valid_registration(init: &Initialization, input: &RegistrationEvent) -> bool {
    valid_common(init, input.generation, &input.request_uri, input.revision)
        && input.registration_revision != 0
        && (1..=30_000).contains(&input.remaining_ms)
        && valid_continuation(init, &input.saved)
}

fn valid_live_admission(init: &Initialization, input: &Admission) -> bool {
    valid_common(init, input.generation, &input.request_uri, input.revision)
        && input.registration_revision != 0
}

fn valid_continuation(init: &Initialization, saved: &Continuation) -> bool {
    saved.schema == init.state_schema && saved.state.len() <= 256
}

impl Runtime {
    /// Whether the router exports the supported deferred policy.
    pub fn has_deferred_policy(&self) -> bool {
        self.deferred.is_some()
    }

    /// Whether the deferred policy also authorizes a second branch.
    pub fn has_late_fork_policy(&self) -> bool {
        self.late_fork.is_some()
    }

    /// Whether the deferred policy authorizes simultaneous live branches.
    pub fn has_live_fork_policy(&self) -> bool {
        self.live_fork.is_some()
    }

    fn deferred_instance(
        &self,
        init: &Initialization,
    ) -> Result<(
        Store<State>,
        bindings::DeferredPolicy,
        wasmtime::component::Instance,
    )> {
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
        Ok((store, policy, instance))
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
        let (mut store, policy, _) = self.deferred_instance(init)?;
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
        if !valid_registration(init, input) {
            bail!("invalid deferred registration event");
        }
        let (mut store, policy, _) = self.deferred_instance(init)?;
        policy.ksip_deferred_policy().call_resume(&mut store, input)
    }

    /// Authorize only a registration-triggered additional branch. The caller
    /// remains responsible for revalidating and committing the native branch.
    pub fn authorize_late_fork(
        &self,
        init: &Initialization,
        input: &RegistrationEvent,
    ) -> Result<Resolution> {
        if !valid_registration(init, input) || !matches!(input.cause, Trigger::Registration) {
            bail!("invalid late-fork registration event");
        }
        let index = self
            .late_fork
            .as_ref()
            .ok_or_else(|| wasmtime::format_err!("late-fork policy unavailable"))?;
        let (mut store, _, instance) = self.deferred_instance(init)?;
        let authorize =
            instance.get_typed_func::<(&RegistrationEvent,), (Resolution,)>(&mut store, index)?;
        Ok(authorize.call(&mut store, (input,))?.0)
    }

    /// Authorize a current registration snapshot; native code revalidates it
    /// and commits any branches independently of this guest decision.
    pub fn authorize_live_fork(
        &self,
        init: &Initialization,
        input: &Admission,
    ) -> Result<Resolution> {
        if !valid_live_admission(init, input) {
            bail!("invalid live-fork admission");
        }
        let index = self
            .live_fork
            .as_ref()
            .ok_or_else(|| wasmtime::format_err!("live-fork policy unavailable"))?;
        let (mut store, _, instance) = self.deferred_instance(init)?;
        let authorize =
            instance.get_typed_func::<(&Admission,), (Resolution,)>(&mut store, index)?;
        Ok(authorize.call(&mut store, (input,))?.0)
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
    fn registration_event_bounds_are_shared() {
        let i = init();
        let mut event = RegistrationEvent {
            generation: 4,
            request_uri: "sip:a@example.invalid".into(),
            revision: 1,
            registration_revision: 1,
            cause: Trigger::Registration,
            remaining_ms: 30_000,
            saved: Continuation {
                schema: 0,
                state: vec![],
            },
        };
        assert!(valid_registration(&i, &event));
        event.registration_revision = 0;
        assert!(!valid_registration(&i, &event));
        event.registration_revision = 1;
        for ms in [0, 30_001] {
            event.remaining_ms = ms;
            assert!(!valid_registration(&i, &event));
        }
        event.remaining_ms = 1;
        event.saved.schema = 1;
        assert!(!valid_registration(&i, &event));
    }

    #[test]
    fn live_fork_admission_requires_current_bounded_metadata() {
        let i = init();
        let mut input = Admission {
            generation: 4,
            request_uri: "sip:a@example.invalid".into(),
            revision: 1,
            registration_revision: 1,
        };
        assert!(valid_live_admission(&i, &input));
        input.registration_revision = 0;
        assert!(!valid_live_admission(&i, &input));
        input.registration_revision = 1;
        input.generation = 5;
        assert!(!valid_live_admission(&i, &input));
        input.generation = 4;
        input.revision = 0;
        assert!(!valid_live_admission(&i, &input));
        input.revision = 1;
        input.request_uri = "sip:a@example.invalid\r\nX:y".into();
        assert!(!valid_live_admission(&i, &input));
        input.request_uri = "sip:a@example.invalid".into();
        let mut oversized = i;
        oversized.config_json = vec![0; MAX_INPUT + 1];
        assert!(!valid_live_admission(&oversized, &input));
    }

    #[test]
    fn csharp_access_requires_all_mobile_interfaces_even_for_a_plain_router() {
        let engine = Engine::default();
        let component = Component::new(&engine, wat::parse_str("(component)").unwrap()).unwrap();
        let pre = Linker::<State>::new(&engine)
            .instantiate_pre(&component)
            .unwrap();
        assert!(inspect(&component, &engine, &pre, Profile::Strict).is_ok());
        assert!(inspect(&component, &engine, &pre, Profile::CsharpAccess).is_err());
    }

    #[test]
    fn named_callbacks_with_wrong_signatures_are_rejected_before_publication() {
        let engine = Engine::default();
        let wat = format!(
            r#"(component
                (core module $m (func (export "wrong")))
                (core instance $i (instantiate $m))
                (func $wrong (canon lift (core func $i "wrong")))
                (instance $policy
                    (export "admit" (func $wrong))
                    (export "resume" (func $wrong)))
                (export "{EXPORT}" (instance $policy)))"#
        );
        let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
        let pre = Linker::<State>::new(&engine)
            .instantiate_pre(&component)
            .unwrap();
        for profile in [Profile::Strict, Profile::CsharpAccess] {
            assert!(inspect(&component, &engine, &pre, profile).is_err());
        }
    }
    #[test]
    fn late_fork_wrong_signature_is_rejected() {
        let engine = Engine::default();
        let wat = format!(
            r#"(component
                (core module $m (func (export "wrong")))
                (core instance $i (instantiate $m))
                (func $wrong (canon lift (core func $i "wrong")))
                (instance $policy (export "authorize" (func $wrong)))
                (export "{LATE_FORK_EXPORT}" (instance $policy)))"#
        );
        let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
        let pre = Linker::<State>::new(&engine)
            .instantiate_pre(&component)
            .unwrap();
        assert!(inspect_late_fork(&component, &pre).is_err());
    }

    #[test]
    fn live_fork_wrong_signature_is_rejected() {
        let engine = Engine::default();
        let wat = format!(
            r#"(component
                (core module $m (func (export "wrong")))
                (core instance $i (instantiate $m))
                (func $wrong (canon lift (core func $i "wrong")))
                (instance $policy (export "authorize" (func $wrong)))
                (export "{LIVE_FORK_EXPORT}" (instance $policy)))"#
        );
        let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
        let pre = Linker::<State>::new(&engine)
            .instantiate_pre(&component)
            .unwrap();
        assert!(inspect_live_fork(&component, &pre).is_err());
    }

    #[test]
    fn live_fork_requires_both_predecessor_exports() {
        let engine = Engine::default();
        for predecessor in ["", EXPORT, LATE_FORK_EXPORT] {
            let other = if predecessor.is_empty() {
                String::new()
            } else {
                format!(r#"(export "{predecessor}" (instance $e))"#)
            };
            let wat = format!(
                r#"(component (instance $e) {other} (export "{LIVE_FORK_EXPORT}" (instance $e)))"#
            );
            let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
            let pre = Linker::<State>::new(&engine)
                .instantiate_pre(&component)
                .unwrap();
            for profile in [Profile::Strict, Profile::CsharpAccess] {
                assert!(inspect(&component, &engine, &pre, profile).is_err());
            }
        }
    }

    #[test]
    fn extra_deferred_version_is_rejected() {
        let engine = Engine::default();
        let wat = format!(
            r#"(component (instance $e) (export "{EXPORT}" (instance $e))
                (export "ksip:deferred/late-fork@0.2.0" (instance $e)))"#
        );
        let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
        let pre = Linker::<State>::new(&engine)
            .instantiate_pre(&component)
            .unwrap();
        let error = match inspect(&component, &engine, &pre, Profile::Strict) {
            Ok(_) => panic!("extra version must be rejected"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("unsupported deferred policy export")
        );
        assert!(inspect(&component, &engine, &pre, Profile::CsharpAccess).is_err());
    }

    #[test]
    fn unsupported_and_malformed_deferred_exports_are_rejected() {
        let engine = Engine::default();
        for export in [
            "ksip:deferred/policy@0.2.0",
            "ksip:deferred/late-fork@0.2.0",
            "ksip:deferred/live-fork@0.2.0",
            LIVE_FORK_EXPORT,
            LATE_FORK_EXPORT,
            EXPORT,
        ] {
            let wat = format!(
                r#"(component (core module $m) (core instance $i (instantiate $m)) (instance $e) (export "{export}" (instance $e)))"#
            );
            let component = Component::new(&engine, wat::parse_str(wat).unwrap()).unwrap();
            let linker = Linker::<State>::new(&engine);
            let pre = linker.instantiate_pre(&component).unwrap();
            assert!(inspect(&component, &engine, &pre, Profile::Strict).is_err());
            assert!(inspect(&component, &engine, &pre, Profile::CsharpDiagnostic).is_err());
            assert!(inspect(&component, &engine, &pre, Profile::CsharpProxy).is_err());
            assert!(inspect(&component, &engine, &pre, Profile::CsharpAccess).is_err());
        }
    }
}
