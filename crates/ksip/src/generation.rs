//! Immutable router generations and bounded, single-owner activation bookkeeping.
//! Network effects and transaction/dialog pinning remain native responsibilities.
use ksip_runtime::{
    HostError, Initialization, Request, Runtime, ScopedGrants, ScopedRuntime, Target,
};
use std::collections::BTreeMap;
use std::sync::Arc;

const MAX_GENERATIONS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationError {
    CompileOrInstantiate,
    InitializationRejected,
    StaleActive,
    InvalidSequence,
    IncompatibleConfiguration,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingProfile {
    Legacy,
    External,
    Scoped(ScopedGrants),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedInvocationError {
    WrongProfile,
    Runtime,
}
enum GenerationRuntime {
    Legacy(Arc<Runtime>),
    External(ksip_runtime::external::ExternalRuntime),
    Scoped {
        runtime: Arc<ScopedRuntime>,
        grants: ScopedGrants,
    },
}
pub struct Generation {
    pub id: u64,
    runtime: GenerationRuntime,
    pub init: Arc<Initialization>,
}

impl Generation {
    pub fn external(&self) -> Option<&ksip_runtime::external::ExternalRuntime> {
        match &self.runtime {
            GenerationRuntime::External(runtime) => Some(runtime),
            _ => None,
        }
    }

    pub fn stage_external(
        component: &[u8],
        initial: &Initialization,
        id: u64,
        registry: Arc<ksip_runtime::external::Registry>,
    ) -> Result<Arc<Self>, GenerationError> {
        let runtime = ksip_runtime::external::ExternalRuntime::compile(component, registry)
            .map_err(|_| GenerationError::CompileOrInstantiate)?;
        let mut init = initial.clone();
        init.generation = id;
        runtime
            .validate(&init)
            .map_err(|_| GenerationError::InitializationRejected)?;
        Ok(Arc::new(Self {
            id,
            runtime: GenerationRuntime::External(runtime),
            init: Arc::new(init),
        }))
    }
    /// Construct the initial generation from a runtime already validated by the host.
    pub fn new(runtime: Arc<Runtime>, init: Arc<Initialization>) -> Arc<Self> {
        Arc::new(Self {
            id: init.generation,
            runtime: GenerationRuntime::Legacy(runtime),
            init,
        })
    }

    /// Legacy-only access; a typed generation never exposes a legacy runtime.
    pub fn legacy_runtime(&self) -> Option<&Runtime> {
        match &self.runtime {
            GenerationRuntime::Legacy(runtime) => Some(runtime),
            _ => None,
        }
    }
    /// A live reload must preserve a required mobile authorization step.
    /// Existing waits still use the exact generation they acquired at lookup.
    pub fn has_deferred_policy(&self) -> bool {
        self.legacy_runtime()
            .is_some_and(Runtime::has_deferred_policy)
    }
    /// A reload cannot remove authorization for a previously enabled late fork.
    pub fn has_late_fork_policy(&self) -> bool {
        self.legacy_runtime()
            .is_some_and(Runtime::has_late_fork_policy)
    }
    /// A reload cannot remove authorization for simultaneous live branches.
    pub fn has_live_fork_policy(&self) -> bool {
        self.legacy_runtime()
            .is_some_and(Runtime::has_live_fork_policy)
    }
    pub fn profile(&self) -> RoutingProfile {
        match &self.runtime {
            GenerationRuntime::Legacy(_) => RoutingProfile::Legacy,
            GenerationRuntime::External(_) => RoutingProfile::External,
            GenerationRuntime::Scoped { grants, .. } => RoutingProfile::Scoped(*grants),
        }
    }
    /// Explicitly stage a 0.2 component with immutable operator grants. The
    /// 0.2 ABI has no initialization export; instantiate with no capabilities.
    pub fn stage_typed(
        component: &[u8],
        initial: &Initialization,
        id: u64,
        grants: ScopedGrants,
    ) -> Result<Arc<Self>, GenerationError> {
        let runtime = Arc::new(
            ScopedRuntime::compile(component).map_err(|_| GenerationError::CompileOrInstantiate)?,
        );
        runtime
            .validate()
            .map_err(|_| GenerationError::CompileOrInstantiate)?;
        let mut init = initial.clone();
        init.generation = id;
        Ok(Arc::new(Self {
            id,
            runtime: GenerationRuntime::Scoped { runtime, grants },
            init: Arc::new(init),
        }))
    }
    /// Execute a typed generation with the grants pinned at staging. Calling
    /// this on a legacy generation fails closed; no alternative ABI is tried.
    pub fn propose_typed(
        &self,
        request: Request,
        authorize: impl FnOnce(&str, &Target) -> bool,
    ) -> Result<Result<(Target, Request), HostError>, TypedInvocationError> {
        match &self.runtime {
            GenerationRuntime::Scoped { runtime, grants } => runtime
                .propose_relay_with_grants(request, *grants, authorize)
                .map_err(|_| TypedInvocationError::Runtime),
            _ => Err(TypedInvocationError::WrongProfile),
        }
    }

    /// Compile and initialize a candidate without altering the active generation.
    /// The strict default runtime profile is used; guest errors are not exposed.
    pub fn stage(
        component: &[u8],
        initial: &Initialization,
        id: u64,
    ) -> Result<Arc<Self>, GenerationError> {
        let runtime = Arc::new(
            Runtime::compile(component).map_err(|_| GenerationError::CompileOrInstantiate)?,
        );
        let mut init = initial.clone();
        init.generation = id;
        match runtime
            .validate(&init)
            .map_err(|_| GenerationError::CompileOrInstantiate)?
        {
            Ok(()) => Ok(Self::new(runtime, Arc::new(init))),
            Err(_) => Err(GenerationError::InitializationRejected),
        }
    }
}

fn same_configuration(a: &Initialization, b: &Initialization) -> bool {
    a.config_json == b.config_json
        && a.config_digest == b.config_digest
        && a.state_schema == b.state_schema
}

struct Versions<T> {
    current: u64,
    entries: BTreeMap<u64, Arc<T>>,
}
impl<T> Versions<T> {
    fn new(id: u64, initial: Arc<T>) -> Self {
        Self {
            current: id,
            entries: BTreeMap::from([(id, initial)]),
        }
    }
    fn active(&self) -> Arc<T> {
        Arc::clone(&self.entries[&self.current])
    }
    fn get(&self, id: u64) -> Option<Arc<T>> {
        self.entries.get(&id).cloned()
    }
    fn activate(
        &mut self,
        expected: u64,
        id: u64,
        candidate: Arc<T>,
    ) -> Result<(), GenerationError> {
        if self.current != expected {
            return Err(GenerationError::StaleActive);
        }
        if expected.checked_add(1) != Some(id) || self.entries.contains_key(&id) {
            return Err(GenerationError::InvalidSequence);
        }
        if self.entries.len() >= MAX_GENERATIONS {
            return Err(GenerationError::Capacity);
        }
        self.entries.insert(id, candidate);
        self.current = id;
        Ok(())
    }
    fn collect(&mut self, live: &[u64]) -> Vec<u64> {
        let retired: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(&id, value)| {
                (id != self.current && !live.contains(&id) && Arc::strong_count(value) == 1)
                    .then_some(id)
            })
            .collect();
        for id in &retired {
            self.entries.remove(id);
        }
        retired
    }
}

/// Mutated only by the ingress owner; clones returned by `active` and `get` pin
/// generations while work is queued or running.
pub struct Manager {
    versions: Versions<Generation>,
}
impl Manager {
    pub fn new(initial: Arc<Generation>) -> Self {
        Self {
            versions: Versions::new(initial.id, initial),
        }
    }
    pub fn active(&self) -> Arc<Generation> {
        self.versions.active()
    }
    pub fn get(&self, id: u64) -> Option<Arc<Generation>> {
        self.versions.get(id)
    }
    /// Compare and activate; callers must explicitly collect drained generations.
    pub fn activate(
        &mut self,
        expected: u64,
        candidate: Arc<Generation>,
    ) -> Result<(), GenerationError> {
        if self.versions.current != expected {
            return Err(GenerationError::StaleActive);
        }
        if candidate.id != candidate.init.generation {
            return Err(GenerationError::InvalidSequence);
        }
        let active = &self.versions.entries[&self.versions.current];
        if active.profile() != candidate.profile()
            || active.external().is_some_and(|a| {
                candidate
                    .external()
                    .is_none_or(|b| !Arc::ptr_eq(&a.registry, &b.registry) || b.registry.revoked())
            })
            || (active.has_deferred_policy() && !candidate.has_deferred_policy())
            || (active.has_late_fork_policy() && !candidate.has_late_fork_policy())
            || (active.has_live_fork_policy() && !candidate.has_live_fork_policy())
            || !same_configuration(&active.init, &candidate.init)
        {
            return Err(GenerationError::IncompatibleConfiguration);
        }
        self.versions.activate(expected, candidate.id, candidate)
    }
    /// Retire only inactive generations with no engine references or Arc leases.
    pub fn collect(&mut self, live: &[u64]) -> Vec<u64> {
        self.versions.collect(live)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn init(id: u64) -> Initialization {
        Initialization {
            generation: id,
            config_json: b"{}".to_vec(),
            config_digest: "digest".into(),
            state_schema: 1,
        }
    }
    #[test]
    fn configuration_comparison_ignores_only_generation() {
        let initial = init(1);
        assert!(same_configuration(&initial, &init(2)));
        let mut changed = init(2);
        changed.config_json.push(b' ');
        assert!(!same_configuration(&initial, &changed));
        let mut changed = init(2);
        changed.config_digest.push('x');
        assert!(!same_configuration(&initial, &changed));
        let mut changed = init(2);
        changed.state_schema = 2;
        assert!(!same_configuration(&initial, &changed));
    }
    #[test]
    fn activation_is_consecutive_and_compare_checked() {
        let mut v = Versions::new(7, Arc::new("seven"));
        assert_eq!(
            v.activate(6, 8, Arc::new("stale")),
            Err(GenerationError::StaleActive)
        );
        assert_eq!(
            v.activate(7, 9, Arc::new("skip")),
            Err(GenerationError::InvalidSequence)
        );
        assert_eq!(*v.active(), "seven");
        assert_eq!(v.activate(7, 8, Arc::new("eight")), Ok(()));
        assert_eq!(*v.active(), "eight");
        let mut overflow = Versions::new(u64::MAX, Arc::new(0));
        assert_eq!(
            overflow.activate(u64::MAX, 0, Arc::new(1)),
            Err(GenerationError::InvalidSequence)
        );
    }
    #[test]
    fn live_ids_and_arc_leases_pin_until_collection() {
        let mut v = Versions::new(1, Arc::new(1));
        let queued = v.active();
        v.activate(1, 2, Arc::new(2)).unwrap();
        v.activate(2, 3, Arc::new(3)).unwrap();
        assert!(v.collect(&[2]).is_empty());
        drop(queued);
        assert_eq!(v.collect(&[2]), vec![1]);
        assert!(v.get(1).is_none());
        assert_eq!(v.collect(&[]), vec![2]);
        assert_eq!(*v.active(), 3);
    }
    #[test]
    fn capacity_fails_closed_until_retirement() {
        let mut v = Versions::new(1, Arc::new(1));
        for id in 2..=4 {
            v.activate(id - 1, id, Arc::new(id)).unwrap();
        }
        assert_eq!(
            v.activate(4, 5, Arc::new(5)),
            Err(GenerationError::Capacity)
        );
        assert_eq!(*v.active(), 4);
        assert_eq!(v.collect(&[1, 2, 3]), Vec::<u64>::new());
        assert_eq!(v.collect(&[2, 3]), vec![1]);
        assert_eq!(v.activate(4, 5, Arc::new(5)), Ok(()));
    }
}
