use crate::error::AnalysisError;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use crate::artifact::{
    CallableAdapter, CallableArgument, CallableOrigin, CallableParameter, CallbackBoundary,
    SourceRangeFact,
};
use crate::effects::concrete::ConcreteSource;
use crate::trace::{FunctionId, InvocationId};

use crate::artifact::same_call_source_site;
use crate::artifact::{
    ArtifactFacts, CallFact, CallId, CallKindFact, CallSiteId, CallTargetFact, FunctionFact,
    FunctionId as StableFunctionId, IndirectCallKindFact, MacroExpansionFact,
    same_macro_provenance,
};
use crate::namespace::StableDefPathHash;

/// A lowered invocation edge target.
///
/// Concrete targets carry effects along reachable runtime calls.
/// `Unknown` records the unresolved implementation without inventing a callee.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallTarget {
    Function(FunctionId),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvocationResolution {
    Resolved,
    PartiallyResolved { reason: UnresolvedCallTargetReason },
    Unresolved { reason: UnresolvedCallTargetReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnresolvedCallTargetReason {
    FunctionPointer,
    DynamicDispatch,
    GenericDispatch,
    UnavailableBody,
    Opaque,
}

/// One extracted call edge within its caller. Several invocations can share a source site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    id: InvocationId,
    provenance: InvocationProvenance,
    targets: Vec<CallTarget>,
    declarations: Vec<FunctionId>,
    edge: CallFact,
    /// Display aliases for the macro frames shared by this source site.
    macro_provenance: Arc<[MacroExpansionFact]>,
}

/// Physical caller and transparent adapters in caller-to-target order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationProvenance {
    pub caller: FunctionId,
    pub adapters: Box<[FunctionId]>,
    pub callback: Option<crate::artifact::CallbackBoundary>,
}

impl Invocation {
    #[must_use]
    pub const fn id(&self) -> InvocationId {
        self.id
    }

    #[must_use]
    pub const fn caller(&self) -> FunctionId {
        self.provenance.caller
    }

    #[must_use]
    pub const fn provenance(&self) -> &InvocationProvenance {
        &self.provenance
    }

    #[must_use]
    pub fn invokes_callable_parameter(&self) -> bool {
        self.provenance.callback.is_some()
    }

    #[must_use]
    pub fn edge(&self) -> &CallFact {
        &self.edge
    }

    pub fn declaration_targets(&self) -> impl Iterator<Item = FunctionId> + '_ {
        self.declarations.iter().copied()
    }

    pub fn function_targets(&self) -> impl Iterator<Item = FunctionId> + '_ {
        self.targets.iter().filter_map(|target| match target {
            CallTarget::Function(function) => Some(*function),
            CallTarget::Unknown => None,
        })
    }

    #[must_use]
    pub fn macro_provenance(&self) -> &[MacroExpansionFact] {
        &self.macro_provenance
    }

    /// Whether the compiler supplies the context for this edge.
    #[must_use]
    pub fn is_suppressed_by_compiler_context(&self) -> bool {
        self.edge.suppressed_by_compiler_context
    }

    #[must_use]
    pub fn is_unresolved(&self) -> bool {
        self.targets.contains(&CallTarget::Unknown)
    }

    #[must_use]
    pub fn resolution(&self) -> InvocationResolution {
        if !self.is_unresolved() {
            return InvocationResolution::Resolved;
        }
        let reason = self.unresolved_reason();
        if self
            .targets
            .iter()
            .any(|target| matches!(target, CallTarget::Function(_)))
        {
            InvocationResolution::PartiallyResolved { reason }
        } else {
            InvocationResolution::Unresolved { reason }
        }
    }

    fn unresolved_reason(&self) -> UnresolvedCallTargetReason {
        if self.edge.indirect_kind == Some(IndirectCallKindFact::DynamicDispatch) {
            return UnresolvedCallTargetReason::DynamicDispatch;
        }
        if self.edge.indirect_kind == Some(IndirectCallKindFact::FunctionPointer) {
            return UnresolvedCallTargetReason::FunctionPointer;
        }
        if self.edge.declaration_target.is_some() {
            return UnresolvedCallTargetReason::GenericDispatch;
        }
        if self
            .edge
            .target
            .function_target()
            .is_some_and(|target| !target.attributes.is_foreign && !target.attributes.has_rust_body)
        {
            return UnresolvedCallTargetReason::UnavailableBody;
        }
        UnresolvedCallTargetReason::Opaque
    }
}

/// Function identity and body location lookups.
/// Built from the supplied artifact facts, including dependencies, and shared
/// by root-scoped invocation graphs.
pub(crate) struct FunctionLookup {
    stable_functions: Vec<StableFunctionId>,
    body_positions: BTreeMap<StableFunctionId, usize>,
}

impl FunctionLookup {
    pub(crate) fn new(artifact: &ArtifactFacts) -> Self {
        Self {
            stable_functions: collect_functions(artifact),
            body_positions: artifact
                .functions
                .iter()
                .enumerate()
                .map(|(index, body)| (body.function, index))
                .collect(),
        }
    }

    fn exact_function(&self, stable: StableFunctionId) -> Option<FunctionId> {
        self.stable_functions
            .binary_search(&stable)
            .ok()
            .map(FunctionId::from_index)
    }
}

/// Graph-local representative of one source site across caller instances.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SourceInvocationId(InvocationId);

/// Invocation view used by the concrete and obligation worklists.
pub struct InvocationGraph {
    function_lookup: Arc<FunctionLookup>,
    included_bodies: BTreeSet<StableFunctionId>,
    included_body_positions: Vec<usize>,
    contract_definitions: BTreeSet<StableDefPathHash>,
    invocations: Vec<Invocation>,
    canonical_sites: Vec<SourceInvocationId>,
    /// Members of each multi-invocation source site, in invocation order.
    source_site_members: BTreeMap<SourceInvocationId, Vec<InvocationId>>,
    source_sites: BTreeMap<(FunctionId, CallSiteId), std::ops::Range<usize>>,
    invocations_by_caller_definition: BTreeMap<StableDefPathHash, Vec<InvocationId>>,
    incoming: Vec<Vec<InvocationId>>,
    contract_visible_incoming: Vec<Vec<InvocationId>>,
    declaration_fallbacks: Vec<Option<StableFunctionId>>,
    raw_call_invocations: BTreeMap<(StableFunctionId, CallId), InvocationId>,
    local_marker_ranges: BTreeMap<ConcreteSource, SourceRangeFact>,
    dependency_crates: BTreeMap<u64, BTreeSet<u64>>,
    body_contexts: Vec<u64>,
    callable_adapters: Vec<bool>,
}

impl InvocationGraph {
    /// Index only anchors physically present in the reporting crate. Use the
    /// raw invocation identity even when the editable text is a macro call.
    pub(crate) fn index_local_markers(
        &mut self,
        artifact: &ArtifactFacts,
        crate_id: u64,
        usable_span: impl Fn(&SourceRangeFact) -> bool,
    ) {
        let mut ranges = BTreeMap::new();
        let mut record = |site,
                          anchors: &[SourceRangeFact],
                          preferred: Option<&SourceRangeFact>| {
            let usable =
                |range: &&SourceRangeFact| range.byte_start < range.byte_end && usable_span(range);
            if let Some(range) = preferred
                .filter(|range| anchors.contains(range))
                .filter(usable)
                .or_else(|| anchors.iter().find(usable))
            {
                ranges.insert(site, range.clone());
            }
        };
        for invocation in self.invocations() {
            if self
                .stable_function(invocation.caller())
                .def_path_hash
                .stable_crate_id()
                == crate_id
            {
                let edge = invocation.edge();
                record(
                    ConcreteSource::Invocation {
                        invocation: invocation.id(),
                    },
                    &edge.marker_anchor_ranges,
                    edge.source_range.as_ref(),
                );
            }
        }
        for body in self
            .included_body_facts(artifact)
            .filter(|body| body.function.def_path_hash.stable_crate_id() == crate_id)
        {
            for fact in &body.effects {
                record(
                    ConcreteSource::Effect {
                        owner: body.function,
                        effect: fact.id,
                    },
                    &fact.marker_anchor_ranges,
                    fact.source_range.as_ref(),
                );
            }
        }
        self.local_marker_ranges = ranges;
    }

    pub(crate) fn local_marker_range(&self, site: ConcreteSource) -> Option<&SourceRangeFact> {
        self.local_marker_ranges.get(&site)
    }

    /// The context that owns execution of this body, independent of its `DefId`.
    #[must_use]
    pub fn body_context(&self, function: FunctionId) -> u64 {
        self.body_contexts[function.index()]
    }

    #[must_use]
    pub(crate) fn adapter_consumer(&self, function: FunctionId) -> Option<u64> {
        self.callable_adapters[function.index()].then(|| self.body_context(function))
    }

    /// Index only bodies transitively invoked by the selected report roots.
    /// Function identities remain global so generic aliases and declaration
    /// contracts can still be resolved without indexing unrelated bodies.
    pub fn from_artifact_roots(
        artifact: &ArtifactFacts,
        roots: &[StableFunctionId],
    ) -> Result<Self, AnalysisError> {
        let function_lookup = Arc::new(FunctionLookup::new(artifact));
        Self::from_function_lookup_roots(artifact, &function_lookup, roots, |_| false)
    }

    pub(crate) fn from_function_lookup_roots(
        artifact: &ArtifactFacts,
        function_lookup: &Arc<FunctionLookup>,
        roots: &[StableFunctionId],
        has_contract: impl Fn(StableDefPathHash) -> bool,
    ) -> Result<Self, AnalysisError> {
        let function_count = function_lookup.stable_functions.len();
        let mut graph = Self {
            incoming: vec![Vec::new(); function_count],
            contract_visible_incoming: vec![Vec::new(); function_count],
            declaration_fallbacks: vec![None; function_count],
            function_lookup: Arc::clone(function_lookup),
            included_bodies: BTreeSet::new(),
            included_body_positions: Vec::new(),
            contract_definitions: BTreeSet::new(),
            invocations: Vec::new(),
            canonical_sites: Vec::new(),
            source_site_members: BTreeMap::new(),
            source_sites: BTreeMap::new(),
            invocations_by_caller_definition: BTreeMap::new(),
            raw_call_invocations: BTreeMap::new(),
            local_marker_ranges: BTreeMap::new(),
            dependency_crates: BTreeMap::new(),
            callable_adapters: vec![false; function_count],
            body_contexts: function_lookup
                .stable_functions
                .iter()
                .map(|function| function.def_path_hash.stable_crate_id())
                .collect(),
        };

        let included = graph.reachable_bodies(artifact, roots);
        let mut included_positions = included
            .iter()
            .map(|function| function_lookup.body_positions[function])
            .collect::<Vec<_>>();
        // Preserve artifact order: invocation IDs are assigned in this order.
        included_positions.sort_unstable();
        let mut forwarders = BTreeMap::new();
        for &position in &included_positions {
            let body = &artifact.functions[position];
            if let Some(function) = graph.function_lookup.exact_function(body.function) {
                graph.callable_adapters[function.index()] = body.callable_adapter.is_some();
                if body.callable_adapter.is_some()
                    && !roots
                        .iter()
                        .any(|root| root.def_path_hash == body.function.def_path_hash)
                    && transparent(body, &has_contract)
                {
                    forwarders.insert(body.function, (function, body));
                }
                graph.body_contexts[function.index()] = match body.provenance {
                    crate::artifact::FunctionFactProvenance::DefiningArtifact => {
                        body.function.def_path_hash.stable_crate_id()
                    }
                    crate::artifact::FunctionFactProvenance::ConsumerInstantiation {
                        consumer_stable_crate_id,
                    } => consumer_stable_crate_id,
                };
            }
            if let Some(declaration) = &body.contract_declaration {
                graph
                    .contract_definitions
                    .insert(declaration.function.def_path_hash);
                let implementations = graph.function_aliases(body.function).collect::<Vec<_>>();
                for implementation in implementations {
                    graph.set_declaration_fallback(implementation, declaration.function)?;
                }
            }
        }
        // Resolve leaves first. Cycles and chains leading into them stay explicit.
        let mut resolved = BTreeMap::new();
        while !forwarders.is_empty() {
            let ready: Vec<_> = forwarders
                .iter()
                .filter_map(|(&key, (_, body))| {
                    body.calls
                        .iter()
                        .all(|c| !concrete_target(c).is_some_and(|id| forwarders.contains_key(&id)))
                        .then_some(key)
                })
                .collect();
            if ready.is_empty() {
                break;
            }
            for key in ready {
                resolved.insert(key, forwarders.remove(&key).expect("known adapter"));
            }
        }
        for &position in &included_positions {
            let body = &artifact.functions[position];
            graph.included_bodies.insert(body.function);
            graph
                .contract_definitions
                .insert(body.function.def_path_hash);
            if !resolved.contains_key(&body.function) {
                graph.collect_body(body, &resolved)?;
            }
        }
        graph.canonicalize_sites();
        graph.included_body_positions = included_positions;
        Ok(graph)
    }

    fn reachable_bodies(
        &self,
        artifact: &ArtifactFacts,
        roots: &[StableFunctionId],
    ) -> BTreeSet<StableFunctionId> {
        let mut pending = VecDeque::new();
        for root in roots {
            pending.extend(self.function_aliases(*root));
        }
        let mut seen = BTreeSet::new();
        let mut reached = BTreeSet::new();
        while let Some(function) = pending.pop_front() {
            if !seen.insert(function) {
                continue;
            }
            let stable = self.stable_function(function);
            // A concrete consumer instance can use effects and marker evidence
            // recorded in its defining artifact's generic body.
            if stable.instance_hash.is_some() {
                let definition = StableFunctionId::generic(stable.def_path_hash);
                if let Some(generic) = self.function_lookup.exact_function(definition) {
                    pending.push_back(generic);
                }
            }
            let Some(body) = self
                .function_lookup
                .body_positions
                .get(&stable)
                .map(|&position| &artifact.functions[position])
            else {
                continue;
            };
            reached.insert(stable);
            for call in &body.calls {
                if !call.kind.is_invocation() {
                    continue;
                }
                if let Some(target) =
                    concrete_target(call).and_then(|target| self.invocation_target(target))
                {
                    pending.push_back(target);
                }
            }
        }
        reached
    }

    /// Reachable bodies in their original artifact order, without scanning
    /// unrelated workspace functions for each report root and effect.
    pub(crate) fn included_body_facts<'a>(
        &'a self,
        artifact: &'a ArtifactFacts,
    ) -> impl Iterator<Item = &'a FunctionFact> + 'a {
        self.included_body_positions
            .iter()
            .map(|&position| &artifact.functions[position])
    }

    #[must_use]
    pub fn includes_body(&self, function: StableFunctionId) -> bool {
        self.included_bodies.contains(&function)
    }

    #[must_use]
    pub fn includes_contract_definition(&self, function: StableFunctionId) -> bool {
        self.contract_definitions.contains(&function.def_path_hash)
    }

    pub(crate) fn contract_definitions(&self) -> impl Iterator<Item = &StableDefPathHash> {
        self.contract_definitions.iter()
    }

    /// Bodies and callable surfaces visible from this root, without scanning
    /// the workspace-wide table of unrelated generic instances.
    #[must_use]
    pub fn contract_visible_functions(&self) -> BTreeSet<FunctionId> {
        self.included_bodies
            .iter()
            .map(|&body| {
                self.function_lookup
                    .exact_function(body)
                    .expect("included body is indexed")
            })
            .chain(self.invocations.iter().flat_map(|invocation| {
                invocation
                    .function_targets()
                    .chain(invocation.declaration_targets())
            }))
            .collect()
    }

    /// Attach policy-neutral artifact dependency relationships. Compute the
    /// transitive closure without making any dependency globally trusted.
    pub fn set_dependencies(&mut self, direct: &BTreeMap<u64, BTreeSet<u64>>) {
        for owner in direct.keys().copied() {
            let mut dependencies = BTreeSet::new();
            let mut queue = direct[&owner].iter().copied().collect::<Vec<_>>();
            while let Some(dependency) = queue.pop() {
                if dependencies.insert(dependency)
                    && let Some(children) = direct.get(&dependency)
                {
                    queue.extend(children.iter().copied());
                }
            }
            self.dependency_crates.insert(owner, dependencies);
        }
    }

    #[must_use]
    pub fn is_dependency(&self, owner: u64, dependency: u64) -> bool {
        self.dependency_crates
            .get(&owner)
            .is_some_and(|dependencies| dependencies.contains(&dependency))
    }

    #[must_use]
    pub fn function(&self, stable: StableFunctionId) -> Option<FunctionId> {
        stable
            .resolution_candidates()
            .find_map(|candidate| self.function_lookup.exact_function(candidate))
    }

    fn invocation_target(&self, stable: StableFunctionId) -> Option<FunctionId> {
        stable
            .resolution_candidates()
            .find(|candidate| self.function_lookup.body_positions.contains_key(candidate))
            .and_then(|candidate| self.function_lookup.exact_function(candidate))
            .or_else(|| self.function(stable))
    }

    #[must_use]
    pub fn stable_function(&self, function: FunctionId) -> StableFunctionId {
        self.function_lookup.stable_functions[function.index()]
    }

    #[must_use]
    pub fn function_count(&self) -> usize {
        self.function_lookup.stable_functions.len()
    }

    /// Returns every exact or generic graph identity for one source definition.
    pub fn function_aliases(
        &self,
        stable: StableFunctionId,
    ) -> impl Iterator<Item = FunctionId> + '_ {
        let functions = &self.function_lookup.stable_functions;
        let start =
            functions.partition_point(|function| function.def_path_hash < stable.def_path_hash);
        let end =
            functions.partition_point(|function| function.def_path_hash <= stable.def_path_hash);
        (start..end).map(FunctionId::from_index)
    }

    /// Trait/interface declarations whose contract is the fallback for one
    /// compiler-resolved implementation.
    #[must_use]
    pub fn contract_declaration(&self, function: FunctionId) -> Option<StableFunctionId> {
        self.declaration_fallbacks[function.index()]
    }

    fn set_declaration_fallback(
        &mut self,
        function: FunctionId,
        declaration: StableFunctionId,
    ) -> Result<(), AnalysisError> {
        match self.declaration_fallbacks[function.index()] {
            None => {
                self.declaration_fallbacks[function.index()] = Some(declaration);
            }
            Some(existing) if existing.def_path_hash == declaration.def_path_hash => {}
            Some(existing) => {
                return Err(AnalysisError::new(format!(
                    "implementation {:?} has conflicting contract declarations {existing:?} and {declaration:?}",
                    self.stable_function(function),
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn canonical_source_site(&self, id: InvocationId) -> SourceInvocationId {
        self.canonical_sites[id.index()]
    }

    fn canonicalize_sites(&mut self) {
        for ids in self.invocations_by_caller_definition.values() {
            // Bodies are collected contiguously. Most definitions have only one body.
            let Some((&first, rest)) = ids.split_first() else {
                continue;
            };
            if rest.last().is_none_or(|&last| {
                self.invocation(first).caller() == self.invocation(last).caller()
            }) {
                continue;
            }
            // Each local site occupies a contiguous run. Only compare representatives
            // from the same definition, using ranges to narrow the candidate set.
            let mut buckets = HashMap::new();
            for &id in ids {
                if self.canonical_sites[id.index()].0 != id {
                    continue;
                }
                let first = &self.invocations[id.index()];
                let edge = first.edge();
                let Some(range) = &edge.source_range else {
                    continue;
                };
                let local = &self.source_sites[&(first.caller(), edge.call_site)];
                if self.invocations[local.clone()]
                    .iter()
                    .all(|inv| same_call_source_site(edge, inv.edge()))
                {
                    buckets.entry(range).or_insert_with(Vec::new).push(first);
                }
            }

            for mut candidates in buckets.into_values().filter(|sites| sites.len() > 1) {
                while let Some(first) = candidates.pop() {
                    // Two sites in one body can share a span (e.g. loop lowering).
                    // Exclude that body's ambiguous matches from cross-body merging.
                    let mut unique = BTreeMap::from([(first.caller(), Some(first))]);
                    candidates.retain(|other| {
                        if !same_call_source_site(first.edge(), other.edge()) {
                            return true;
                        }
                        unique
                            .entry(other.caller())
                            .and_modify(|entry| *entry = None)
                            .or_insert(Some(*other));
                        false
                    });
                    let mut sites = unique.into_values().flatten();
                    if let Some(representative) = sites.next() {
                        for site in sites {
                            let local = &self.source_sites[&(site.caller(), site.edge.call_site)];
                            self.canonical_sites[local.clone()]
                                .fill(SourceInvocationId(representative.id));
                        }
                    }
                }
            }
        }
        for (index, &site) in self.canonical_sites.iter().enumerate() {
            if site.0.index() != index {
                self.source_site_members
                    .entry(site)
                    .or_insert_with(|| vec![site.0])
                    .push(InvocationId::from_index(index));
            }
        }
        for members in self.source_site_members.values_mut() {
            members.sort_unstable();
        }
    }

    /// All invocations that project the same physical source call, including `invocation`.
    #[must_use]
    pub fn invocation_aliases(&self, invocation: InvocationId) -> &[InvocationId] {
        self.source_site_members
            .get(&self.canonical_source_site(invocation))
            .map_or(
                std::slice::from_ref(&self.invocation(invocation).id),
                Vec::as_slice,
            )
    }

    #[cfg(test)]
    fn site_invocations(&self, id: InvocationId) -> &[Invocation] {
        let invocation = self.invocation(id);
        &self.invocations
            [self.source_sites[&(invocation.caller(), invocation.edge.call_site)].clone()]
    }

    #[must_use]
    pub fn invocation(&self, invocation: InvocationId) -> &Invocation {
        &self.invocations[invocation.index()]
    }

    #[must_use]
    pub fn invocations(&self) -> impl ExactSizeIterator<Item = &Invocation> {
        self.invocations.iter()
    }

    pub(crate) fn source_sites(&self) -> impl Iterator<Item = &[Invocation]> {
        self.source_sites
            .values()
            .map(|range| &self.invocations[range.clone()])
    }

    #[must_use]
    pub fn invocation_for_raw_call(
        &self,
        caller: StableFunctionId,
        call: CallId,
    ) -> Option<InvocationId> {
        self.raw_call_invocations.get(&(caller, call)).copied()
    }

    fn collect_body(
        &mut self,
        body: &FunctionFact,
        forwarders: &BTreeMap<StableFunctionId, (FunctionId, &FunctionFact)>,
    ) -> Result<(), AnalysisError> {
        let stable_caller = body.function;
        let calls = &body.calls;
        let caller = self.function(stable_caller).ok_or_else(|| {
            AnalysisError::new(format!("missing caller function {stable_caller:?}"))
        })?;
        let mut sites = BTreeMap::<CallSiteId, Vec<&CallFact>>::new();
        for call in calls.iter().filter(|call| call.kind.is_invocation()) {
            sites.entry(call.call_site).or_default().push(call);
        }
        for (site, edges) in sites {
            if edges.iter().any(|edge| {
                !same_macro_provenance(&edges[0].macro_expansions, &edge.macro_expansions)
            }) {
                return Err(AnalysisError::new(format!(
                    "source invocation {} in {:?} has inconsistent macro provenance",
                    site.index(),
                    stable_caller
                )));
            }
            let provenance: Arc<[_]> = collect_macro_provenance_aliases(&edges).into();
            let start = self.invocations.len();
            let mut pending = Vec::new();
            for edge in edges {
                let mut initial = edge.clone();
                initial.callback_boundary = forwarding_boundary(body, edge);
                let mut current = Some((initial, Vec::new()));
                while let Some((call, mut adapters)) = current.take().or_else(|| pending.pop()) {
                    if let Some(&(id, adapter)) =
                        concrete_target(&call).and_then(|id| forwarders.get(&id))
                    {
                        adapters.push(id);
                        let (first, rest) = adapter
                            .calls
                            .split_first()
                            .expect("verified forwarding body");
                        for next in rest.iter().rev() {
                            pending.push((
                                compose_call(call.clone(), adapter, next),
                                adapters.clone(),
                            ));
                        }
                        current = Some((compose_call(call, adapter, first), adapters));
                        continue;
                    }
                    self.add_invocation(
                        InvocationProvenance {
                            caller,
                            adapters: adapters.into_boxed_slice(),
                            callback: call.callback_boundary.clone(),
                        },
                        stable_caller,
                        call,
                        Arc::clone(&provenance),
                    )?;
                }
            }
            let local = start..self.invocations.len();
            let first = InvocationId::from_index(start);
            self.canonical_sites
                .extend(self.invocations[local.clone()].iter().map(|inv| {
                    SourceInvocationId(if inv.edge.source_range.is_some() {
                        first
                    } else {
                        inv.id
                    })
                }));
            self.source_sites.insert((caller, site), local);
        }
        Ok(())
    }

    fn add_invocation(
        &mut self,
        provenance: InvocationProvenance,
        stable_caller: StableFunctionId,
        call: CallFact,
        macro_provenance: Arc<[MacroExpansionFact]>,
    ) -> Result<(), AnalysisError> {
        let mut targets = Vec::new();
        let mut declarations = Vec::new();
        match (
            &call.target,
            concrete_target(&call),
            declaration_target(&call),
        ) {
            (CallTargetFact::Function(_), Some(target), _) => {
                let target = self.invocation_target(target).ok_or_else(|| {
                    AnalysisError::new(format!("missing invocation target function {target:?}"))
                })?;
                targets.push(CallTarget::Function(target));
                if let Some(declaration) = call
                    .declaration_target
                    .as_ref()
                    .map(|target| target.function)
                {
                    if call.kind == CallKindFact::DropInPlace || !provenance.adapters.is_empty() {
                        let api = self.function(declaration).ok_or_else(|| {
                            AnalysisError::new(format!(
                                "missing invocation declaration function {declaration:?}"
                            ))
                        })?;
                        declarations.push(api);
                    } else {
                        self.set_declaration_fallback(target, declaration)?;
                    }
                }
            }
            (CallTargetFact::OpaqueBoundary { .. }, _, Some(target)) => {
                let target = self.function(target).ok_or_else(|| {
                    AnalysisError::new(format!(
                        "missing invocation declaration function {target:?}"
                    ))
                })?;
                declarations.push(target);
            }
            _ => {
                targets.push(CallTarget::Unknown);
            }
        }
        if matches!(call.target, CallTargetFact::OpaqueBoundary { .. })
            && !targets.contains(&CallTarget::Unknown)
        {
            targets.push(CallTarget::Unknown);
        }
        if call.target.function_target().is_some_and(|target| {
            !target.attributes.has_rust_body
                && !target.attributes.is_foreign
                && !target
                    .function
                    .resolution_candidates()
                    .any(|candidate| self.function_lookup.body_positions.contains_key(&candidate))
        }) {
            targets.push(CallTarget::Unknown);
        }
        let id = InvocationId::from_index(self.invocations.len());
        self.raw_call_invocations
            .entry((stable_caller, call.id))
            .or_insert(id);
        let invocation = Invocation {
            id,
            provenance,
            targets,
            declarations,
            edge: call,
            macro_provenance,
        };
        for target in invocation.function_targets() {
            self.incoming[target.index()].push(id);
            self.contract_visible_incoming[target.index()].push(id);
        }
        for declaration in invocation.declaration_targets() {
            let definition = self.stable_function(declaration).def_path_hash;
            self.contract_definitions.insert(definition);
            let incoming = &mut self.contract_visible_incoming[declaration.index()];
            if incoming.last() != Some(&id) {
                incoming.push(id);
            }
        }
        self.invocations_by_caller_definition
            .entry(stable_caller.def_path_hash)
            .or_default()
            .push(id);
        self.invocations.push(invocation);
        Ok(())
    }
}

/// Several resolved RTA candidates at one dispatch site are alternatives,
/// whereas two separate calls would make this a non-transparent body.
fn transparent(body: &FunctionFact, has_contract: &impl Fn(StableDefPathHash) -> bool) -> bool {
    let Some(first) = body.calls.first() else {
        return false;
    };
    let safe_declaration = |target: &crate::artifact::FunctionTargetFact| {
        target.contracts.effects.is_empty() && !has_contract(target.function.def_path_hash)
    };
    !has_contract(body.function.def_path_hash)
        && body
            .contract_declaration
            .as_ref()
            .is_none_or(safe_declaration)
        && body.effects.is_empty()
        && body.markers.is_empty()
        && body.calls.iter().all(|call| {
            call.call_site == first.call_site
                && (body.calls.len() == 1
                    || call.indirect_kind == Some(IndirectCallKindFact::DynamicDispatch))
                && matches!(
                    (call.kind, call.indirect_kind),
                    (CallKindFact::DirectCall, None)
                        | (
                            CallKindFact::IndirectCall,
                            Some(IndirectCallKindFact::DynamicDispatch)
                        )
                )
                && call.invocation_effects.is_empty()
                && call.declaration_target.is_none()
                && !call.suppressed_by_compiler_context
                && call.macro_expansions.is_empty()
                && concrete_target(call).is_some()
        })
}

fn forwarding_boundary(body: &FunctionFact, call: &CallFact) -> Option<CallbackBoundary> {
    // Standard callable adapters invoke self, even when MIR projects through
    // the internal representation of a Box to access the pointee.
    if body.callable_adapter == Some(CallableAdapter::Receiver)
        && call.callback_boundary == Some(CallbackBoundary::Unknown)
    {
        Some(CallbackBoundary::Parameter(CallableParameter::Value(0)))
    } else {
        call.callback_boundary.clone()
    }
}

/// Keep the user's call identity and express the forwarded receiver and
/// arguments in the caller's parameter space. Missing evidence stays unknown.
fn compose_call(mut call: CallFact, adapter: &FunctionFact, inner: &CallFact) -> CallFact {
    call.target = inner.target.clone();
    let binding = |parameter: &CallableParameter| parameter.resolve(&call.callable_arguments);
    if call.callback_boundary.is_none() {
        call.callback_boundary = match forwarding_boundary(adapter, inner) {
            Some(CallbackBoundary::Parameter(parameter)) => match binding(&parameter) {
                Some(CallableOrigin::Forwarded(p)) => Some(CallbackBoundary::Parameter(p)),
                Some(CallableOrigin::Local) => None,
                None => Some(CallbackBoundary::Unknown),
            },
            boundary => boundary,
        };
    }
    let mut composed: Vec<_> = inner
        .callable_arguments
        .iter()
        .filter_map(|arg| {
            let origin = match &arg.origin {
                CallableOrigin::Forwarded(p) => binding(p)?,
                CallableOrigin::Local => CallableOrigin::Local,
            };
            Some(CallableArgument {
                callee_parameter: arg.callee_parameter.clone(),
                origin,
            })
        })
        .collect();
    if adapter.callable_adapter == Some(CallableAdapter::Receiver) {
        // The blanket implementation forwards self unchanged. Its erased
        // receiver (or Box internals) can hide the caller's capture bindings.
        let receiver = |arg: &CallableArgument| {
            matches!(
                arg.callee_parameter,
                CallableParameter::Value(0) | CallableParameter::Projected(0, _)
            )
        };
        composed.retain(|arg| !receiver(arg));
        composed.extend(call.callable_arguments.into_iter().filter(receiver));
    }
    call.callable_arguments = composed;
    call
}

fn collect_macro_provenance_aliases(raw_edges: &[&CallFact]) -> Vec<MacroExpansionFact> {
    let Some(first) = raw_edges.first() else {
        return Vec::new();
    };
    let mut provenance = Vec::new();
    for index in 0..first.macro_expansions.len() {
        let mut aliases = raw_edges
            .iter()
            .map(|edge| edge.macro_expansions[index].clone())
            .collect::<Vec<_>>();
        aliases.sort_by(|left, right| left.display_path.cmp(&right.display_path));
        aliases.dedup();
        provenance.extend(aliases);
    }
    provenance
}

impl InvocationGraph {
    #[must_use]
    pub fn incoming_invocations(&self, function: FunctionId) -> &[InvocationId] {
        &self.incoming[function.index()]
    }

    /// Includes calls to concrete targets and calls through contract declarations.
    #[must_use]
    pub fn incoming_contract_visible_invocations(&self, function: FunctionId) -> &[InvocationId] {
        &self.contract_visible_incoming[function.index()]
    }

    #[must_use]
    pub fn caller(&self, invocation: InvocationId) -> FunctionId {
        self.invocation(invocation).caller()
    }
}

fn collect_functions(artifact: &ArtifactFacts) -> Vec<StableFunctionId> {
    let mut functions = artifact
        .functions
        .iter()
        .map(|body| body.function)
        .collect::<Vec<_>>();
    functions.extend(
        artifact
            .functions
            .iter()
            .filter_map(|body| body.contract_declaration.as_ref())
            .map(|declaration| declaration.function),
    );
    for call in artifact.functions.iter().flat_map(|body| &body.calls) {
        if let Some(target) = graph_target(call) {
            functions.push(target);
        }
        if call.kind == CallKindFact::DropInPlace {
            functions.extend(declaration_target(call));
        }
    }
    functions.sort_unstable();
    functions.dedup();
    functions
}

fn concrete_target(call: &CallFact) -> Option<StableFunctionId> {
    match &call.target {
        CallTargetFact::Function(target) => Some(target.function),
        CallTargetFact::OpaqueBoundary { .. } => None,
    }
}

fn declaration_target(call: &CallFact) -> Option<StableFunctionId> {
    call.declaration_target
        .as_ref()
        .map(|target| target.function)
        .or(match &call.target {
            CallTargetFact::OpaqueBoundary {
                target: Some(target),
                ..
            } => Some(target.function),
            CallTargetFact::Function(_) | CallTargetFact::OpaqueBoundary { target: None, .. } => {
                None
            }
        })
}

fn graph_target(call: &CallFact) -> Option<StableFunctionId> {
    concrete_target(call).or_else(|| declaration_target(call))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::annotations::AnnotationIndex;
    use crate::artifact::{
        ArtifactFacts, CallFact, CallId, CallKindFact, CallSiteId, CallTargetFact, EffectFact,
        EffectId, EffectKey, EffectKind, FunctionAttributesFact, FunctionContractsFact,
        FunctionFact, FunctionFactProvenance, FunctionId as StableFunctionId, FunctionTargetFact,
        IndirectCallKindFact, MacroExpansionFact, SourceFileFact, SourceFileId, SourceRangeFact,
        StableInstanceHash,
    };
    use crate::effects::concrete::ConcreteTermination;
    use crate::effects::concrete::probe_concrete_effect_for;
    use crate::effects::panic::Panic;
    use crate::namespace::StableDefPathHash;

    use super::{
        CallTarget, FunctionLookup, InvocationGraph, InvocationResolution,
        UnresolvedCallTargetReason,
    };

    fn stable_function(index: u64) -> StableFunctionId {
        let value = format!("{index:016x}{:016x}", index + 100);
        let hash = serde_json::from_str::<StableDefPathHash>(&format!("\"{value}\""))
            .expect("valid stable hash");
        StableFunctionId::generic(hash)
    }

    fn exact_function(definition: StableFunctionId, index: u64) -> StableFunctionId {
        let value = format!("{index:016x}{:016x}", index + 200);
        let instance = serde_json::from_str::<StableInstanceHash>(&format!("\"{value}\""))
            .expect("valid stable instance hash");
        StableFunctionId::exact(definition.def_path_hash, instance)
    }

    fn attributes() -> FunctionAttributesFact {
        FunctionAttributesFact {
            is_unsafe: false,
            is_exported: true,
            has_rust_body: true,
            is_foreign: false,
            namespace_candidates: vec![String::from("sample")],
        }
    }

    fn target(function: StableFunctionId) -> CallTargetFact {
        CallTargetFact::Function(FunctionTargetFact {
            function,
            display_path: format!("function-{}", function.def_path_hash),
            attributes: attributes(),
            contracts: FunctionContractsFact::default(),
        })
    }

    fn opaque() -> CallTargetFact {
        CallTargetFact::OpaqueBoundary {
            description: String::from("indirect call"),
            target: Some(FunctionTargetFact {
                function: stable_function(99),
                display_path: String::from("opaque declaration"),
                attributes: attributes(),
                contracts: FunctionContractsFact::default(),
            }),
        }
    }

    fn opaque_trait_declaration(function: StableFunctionId, description: &str) -> CallTargetFact {
        let CallTargetFact::Function(target) = target(function) else {
            unreachable!("target helper always creates a function target")
        };
        CallTargetFact::OpaqueBoundary {
            description: description.to_owned(),
            target: Some(target),
        }
    }

    fn call(id: u32, site: u32, kind: CallKindFact, target: CallTargetFact) -> CallFact {
        CallFact {
            marker_anchor_ranges: Vec::new(),
            callback_boundary: None,
            callable_arguments: Vec::new(),
            id: CallId::new(id),
            call_site: CallSiteId::new(site),
            kind,
            invocation_effects: Vec::new(),
            suppressed_by_compiler_context: false,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            callee_range: None,
            indirect_kind: None,
            declaration_target: None,
            target,
        }
    }

    fn body(function: StableFunctionId, calls: Vec<CallFact>) -> FunctionFact {
        FunctionFact {
            function,
            provenance: FunctionFactProvenance::DefiningArtifact,
            callable_adapter: None,
            display_path: format!("function-{}", function.def_path_hash),
            attributes: attributes(),
            contract_declaration: None,
            source_range: None,
            calls,
            effects: Vec::new(),
            markers: Vec::new(),
            unverified_marker_probes: Vec::new(),
        }
    }

    #[test]
    fn only_resolved_forwarding_shims_are_folded() {
        let root = stable_function(1);
        let wrapper = stable_function(2);
        let shim = exact_function(stable_function(3), 1);
        let callback = stable_function(4);
        let direct = |target| call(0, 0, CallKindFact::DirectCall, target);
        for resolved in [true, false] {
            let mut adapter = body(
                shim,
                vec![direct(if resolved { target(callback) } else { opaque() })],
            );
            adapter.callable_adapter = Some(super::CallableAdapter::FunctionPointerShim);
            let facts = artifact(vec![
                body(root, vec![direct(target(wrapper))]),
                body(wrapper, vec![direct(target(shim))]),
                adapter,
                body(callback, vec![]),
            ]);
            let graph = InvocationGraph::from_artifact_roots(&facts, &[root]).unwrap();
            let edge = |owner| {
                graph.invocation(
                    graph
                        .invocation_for_raw_call(owner, CallId::new(0))
                        .unwrap(),
                )
            };
            assert_eq!(
                edge(root).provenance().caller,
                graph.function(root).unwrap()
            );
            assert!(edge(root).provenance().adapters.is_empty());
            assert_eq!(
                edge(wrapper).provenance().adapters.as_ref(),
                resolved.then(|| graph.function(shim).unwrap()).as_slice()
            );
            assert_eq!(
                edge(wrapper).function_targets().next(),
                graph.function(if resolved { callback } else { shim })
            );
            assert_eq!(
                graph
                    .invocation_for_raw_call(shim, CallId::new(0))
                    .is_none(),
                resolved
            );
        }
    }

    #[test]
    fn compose_reordered_fields_without_guessing_missing_bindings() {
        use crate::artifact::{
            CallableArgument,
            CallableField::Field,
            CallableOrigin::{Forwarded, Local},
            CallableParameter::Projected,
        };
        let field = |i| Projected(0, vec![Field(1), Field(i)]);
        let mut outer = call(0, 0, CallKindFact::DirectCall, target(stable_function(2)));
        outer.callable_arguments = vec![
            CallableArgument {
                callee_parameter: field(0),
                origin: Local,
            },
            CallableArgument {
                callee_parameter: field(1),
                origin: Forwarded(field(2)),
            },
        ];
        let mut inner = call(1, 1, CallKindFact::DirectCall, target(stable_function(3)));
        inner.callable_arguments = [1, 0, 2]
            .into_iter()
            .enumerate()
            .map(|(i, source)| CallableArgument {
                callee_parameter: field(u32::try_from(i).unwrap()),
                origin: Forwarded(field(source)),
            })
            .collect();
        let composed = super::compose_call(outer, &body(stable_function(2), vec![]), &inner);
        assert_eq!(
            field(0).resolve(&composed.callable_arguments),
            Some(Forwarded(field(2)))
        );
        assert_eq!(field(1).resolve(&composed.callable_arguments), Some(Local));
        assert_eq!(field(2).resolve(&composed.callable_arguments), None);
    }

    #[test]
    fn forward_hidden_capture_through_an_erased_field() {
        use crate::artifact::{
            CallableArgument,
            CallableField::{Capture, Field},
            CallableOrigin::{Forwarded, Local},
            CallableParameter::{Projected, Value},
        };
        let capture = Capture(stable_function(1).def_path_hash, 0);
        let mut arg = CallableArgument {
            callee_parameter: Value(0),
            origin: Forwarded(Projected(2, vec![Field(1)])),
        };
        let requested = Projected(0, vec![capture, Field(0)]);
        assert_eq!(
            requested.resolve(std::slice::from_ref(&arg)),
            Some(Forwarded(Projected(2, vec![Field(1), capture, Field(0)])))
        );
        arg.origin = Local;
        assert_eq!(requested.resolve(&[arg]), None);
    }

    #[test]
    fn fold_receiver_and_shim_per_dispatch_target() {
        use super::{
            CallableAdapter, CallableArgument, CallableOrigin, CallableParameter::Value,
            CallbackBoundary,
        };
        let [root, receiver, shim, first, second] = [1, 2, 3, 4, 5].map(stable_function);
        let direct = |id, to| call(id, id, CallKindFact::DirectCall, target(to));
        let mut outer = direct(0, receiver);
        outer.source_range = Some(source_range(10, 20));
        outer.callable_arguments.push(CallableArgument {
            callee_parameter: Value(0),
            origin: CallableOrigin::Forwarded(Value(2)),
        });
        let capture = super::CallableParameter::Projected(
            0,
            vec![crate::artifact::CallableField::Capture(
                second.def_path_hash,
                0,
            )],
        );
        outer.callable_arguments.push(CallableArgument {
            callee_parameter: capture.clone(),
            origin: CallableOrigin::Forwarded(Value(3)),
        });
        let dispatch = |id, to| {
            let mut edge = call(id, 0, CallKindFact::IndirectCall, target(to));
            edge.indirect_kind = Some(IndirectCallKindFact::DynamicDispatch);
            edge.callback_boundary = Some(CallbackBoundary::Parameter(Value(0)));
            edge
        };
        let mut wrapper = body(receiver, vec![dispatch(0, shim), dispatch(1, second)]);
        wrapper.callable_adapter = Some(CallableAdapter::Receiver);
        let mut adapter = body(shim, vec![direct(0, first)]);
        adapter.callable_adapter = Some(CallableAdapter::FunctionPointerShim);
        let facts = artifact(vec![
            body(root, vec![outer, direct(1, first)]),
            wrapper,
            adapter,
            body(first, vec![]),
            body(second, vec![]),
        ]);
        let graph = InvocationGraph::from_artifact_roots(&facts, &[root]).unwrap();
        let edges = graph.invocations().collect::<Vec<_>>();
        assert_eq!(edges.len(), 3);
        let receiver_id = graph.function(receiver).unwrap();
        assert_eq!(
            &*edges[0].provenance().adapters,
            &[receiver_id, graph.function(shim).unwrap()]
        );
        assert_eq!(&*edges[1].provenance().adapters, &[receiver_id]);
        for (edge, to) in edges.iter().zip([first, second]) {
            assert_eq!(edge.function_targets().next(), graph.function(to));
            assert_eq!(
                edge.provenance().callback,
                Some(CallbackBoundary::Parameter(Value(2)))
            );
            assert_eq!(edge.edge().source_range, Some(source_range(10, 20)));
            assert_eq!(edge.edge().id, CallId::new(0));
        }
        assert_eq!(
            capture.resolve(&edges[1].edge().callable_arguments),
            Some(CallableOrigin::Forwarded(Value(3)))
        );
        assert_eq!(graph.invocation_aliases(edges[0].id()).len(), 2);
        assert!(!edges[2].invokes_callable_parameter());
        assert_eq!(edges[2].function_targets().next(), graph.function(first));
    }

    #[test]
    fn retain_cycles_effects_contracts_and_suppressed_adapters() {
        let [root, a, b, end] = [1, 2, 3, 4].map(stable_function);
        let direct = |to| call(0, 0, CallKindFact::DirectCall, target(to));
        let adapter = |from, to| {
            let mut item = body(from, vec![direct(to)]);
            item.callable_adapter = Some(super::CallableAdapter::Receiver);
            item
        };
        let mut effectful = adapter(a, end);
        effectful.effects.push(EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("bounds-check"),
        });
        let mut suppressed = adapter(a, end);
        suppressed.calls[0].suppressed_by_compiler_context = true;
        for (item, contract) in [
            (adapter(a, b), false),
            (effectful, false),
            (suppressed, false),
            (adapter(a, end), true),
        ] {
            let facts = artifact(vec![
                body(root, vec![direct(a)]),
                item,
                adapter(b, a),
                body(end, vec![]),
            ]);
            let lookup = std::sync::Arc::new(FunctionLookup::new(&facts));
            let graph =
                InvocationGraph::from_function_lookup_roots(&facts, &lookup, &[root], |def| {
                    contract && def == a.def_path_hash
                })
                .unwrap();
            let edge =
                graph.invocation(graph.invocation_for_raw_call(root, CallId::new(0)).unwrap());
            assert_eq!(edge.function_targets().next(), graph.function(a));
            assert!(edge.provenance().adapters.is_empty());
        }
    }

    fn body_with_contract_declaration(
        function: StableFunctionId,
        declaration: StableFunctionId,
    ) -> FunctionFact {
        let mut body = body(function, Vec::new());
        let CallTargetFact::Function(declaration) = target(declaration) else {
            unreachable!("target helper always creates a function target")
        };
        body.contract_declaration = Some(declaration);
        body
    }

    fn artifact(bodies: Vec<FunctionFact>) -> ArtifactFacts {
        ArtifactFacts::new(bodies, Vec::new())
    }

    fn graph_for_all_bodies(
        artifact: &ArtifactFacts,
    ) -> Result<InvocationGraph, super::AnalysisError> {
        let roots = artifact
            .functions
            .iter()
            .map(|body| body.function)
            .collect::<Vec<_>>();
        InvocationGraph::from_artifact_roots(artifact, &roots)
    }

    fn source_file() -> SourceFileFact {
        SourceFileFact {
            logical_path: None,
            id: SourceFileId::new("source-1"),
            filename: String::from("src/lib.rs"),
            content_hash: String::from("sha256:0123456789abcdef"),
            byte_len: 100,
        }
    }

    fn source_range(start: u64, end: u64) -> SourceRangeFact {
        SourceRangeFact {
            file: SourceFileId::new("source-1"),
            byte_start: start,
            byte_end: end,
        }
    }

    #[test]
    fn report_root_graph_descends_only_into_invoked_bodies() {
        let root = stable_function(0);
        let callee = stable_function(1);
        let unrelated = stable_function(2);
        let hidden = stable_function(3);
        let mut hidden_body = body(hidden, Vec::new());
        hidden_body.effects.push(EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("bounds-check"),
        });
        let mut facts = artifact(vec![
            body(
                root,
                vec![call(0, 0, CallKindFact::DirectCall, target(callee))],
            ),
            body(callee, Vec::new()),
            body(
                unrelated,
                vec![call(0, 0, CallKindFact::DirectCall, target(hidden))],
            ),
            hidden_body,
        ]);

        facts.functions.swap(0, 1);
        let graph = InvocationGraph::from_artifact_roots(&facts, &[root]).expect("valid graph");
        assert_eq!(
            graph
                .included_body_facts(&facts)
                .map(|body| body.function)
                .collect::<Vec<_>>(),
            [callee, root],
        );
        assert!(graph.includes_body(root));
        assert!(graph.includes_body(callee));
        assert!(!graph.includes_body(unrelated));
        assert!(!graph.includes_body(hidden));
        assert_eq!(graph.invocations().len(), 1);
        let annotations = AnnotationIndex::from_artifact(&facts, &graph).expect("annotations");
        let namespaces = facts.definition_namespace_index();
        let config = crate::config::test_config();
        let (panic, _) = probe_concrete_effect_for::<Panic>(
            &facts,
            &graph,
            &annotations,
            &namespaces,
            config.effect("panic"),
        )
        .expect("panic effect");
        assert_eq!(panic.source_count(), 0);
    }

    #[test]
    fn shared_function_lookup_preserves_separate_root_graphs() {
        let first = stable_function(0);
        let second = stable_function(1);
        let shared = stable_function(2);
        let first_only = stable_function(3);
        let second_only = stable_function(4);
        let facts = artifact(vec![
            body(
                first,
                vec![
                    call(0, 0, CallKindFact::DirectCall, target(shared)),
                    call(1, 1, CallKindFact::DirectCall, target(first_only)),
                ],
            ),
            body(
                second,
                vec![
                    call(0, 0, CallKindFact::DirectCall, target(shared)),
                    call(1, 1, CallKindFact::DirectCall, target(second_only)),
                ],
            ),
            body(shared, Vec::new()),
            body(first_only, Vec::new()),
            body(second_only, Vec::new()),
        ]);
        let function_lookup = Arc::new(FunctionLookup::new(&facts));
        for (root, included, excluded) in [
            (first, first_only, second_only),
            (second, second_only, first_only),
        ] {
            let shared_lookup_graph = InvocationGraph::from_function_lookup_roots(
                &facts,
                &function_lookup,
                &[root],
                |_| false,
            )
            .expect("valid graph");
            let standalone = InvocationGraph::from_artifact_roots(&facts, &[root])
                .expect("valid standalone graph");
            assert!(Arc::ptr_eq(
                &shared_lookup_graph.function_lookup,
                &function_lookup
            ));
            assert_eq!(
                shared_lookup_graph.function_lookup.stable_functions,
                standalone.function_lookup.stable_functions
            );
            assert_eq!(
                shared_lookup_graph.included_bodies,
                standalone.included_bodies
            );
            assert_eq!(shared_lookup_graph.invocations, standalone.invocations);
            assert_eq!(shared_lookup_graph.incoming, standalone.incoming);
            assert!(shared_lookup_graph.includes_body(included));
            assert!(shared_lookup_graph.includes_body(shared));
            assert!(!shared_lookup_graph.includes_body(excluded));
            assert_eq!(shared_lookup_graph.function_count(), 5);
        }
    }

    #[test]
    fn root_routes_do_not_propagate_into_an_unrelated_caller() {
        let root = stable_function(0);
        let other = stable_function(1);
        let callee = stable_function(2);
        let mut callee_body = body(callee, Vec::new());
        callee_body.effects.push(EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("bounds-check"),
        });
        let facts = artifact(vec![
            body(
                root,
                vec![call(0, 0, CallKindFact::DirectCall, target(callee))],
            ),
            body(
                other,
                vec![call(0, 0, CallKindFact::DirectCall, target(callee))],
            ),
            callee_body,
        ]);
        let graph = graph_for_all_bodies(&facts).expect("graph");
        let annotations = AnnotationIndex::from_artifact(&facts, &graph).expect("annotations");
        let config = crate::config::test_config();
        let (panic, panic_boundaries) = probe_concrete_effect_for::<Panic>(
            &facts,
            &graph,
            &annotations,
            &facts.definition_namespace_index(),
            config.effect("panic"),
        )
        .expect("panic effect");
        let key = EffectKey::new("panic");
        let obligations = crate::effects::obligation::ObligationTracker::probe(
            &graph,
            &annotations,
            config.analysis.effect_doc_matching,
            [(key.clone(), &panic_boundaries)],
        );
        let tracked =
            crate::effects::obligation::TrackedEffect::new(&panic, &obligations, &panic_boundaries);
        let trace = crate::trace::trace_effect(
            &graph,
            &tracked,
            &key,
            &crate::trace::RootRoutes::new(&graph, &[graph.function(root).expect("root")]),
        );
        assert!(
            trace
                .nodes()
                .any(|node| node.function() == graph.function(root).expect("root"))
        );
        assert!(
            !trace
                .nodes()
                .any(|node| node.function() == graph.function(other).expect("other"))
        );
    }

    #[test]
    fn direct_and_tail_calls_record_runtime_incoming_edges() {
        let root = stable_function(0);
        let middle = stable_function(1);
        let leaf = stable_function(2);
        let facts = artifact(vec![
            body(
                root,
                vec![call(0, 0, CallKindFact::TailCall, target(middle))],
            ),
            body(
                middle,
                vec![call(0, 0, CallKindFact::DirectCall, target(leaf))],
            ),
            body(leaf, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let leaf_id = graph.function(leaf).expect("leaf function");
        let middle_id = graph.function(middle).expect("middle function");
        let leaf_call = graph.incoming_invocations(leaf_id)[0];
        let invocation = graph.invocation(leaf_call);

        assert_eq!(graph.caller(leaf_call), middle_id);
        assert_eq!(invocation.id(), leaf_call);
        assert_eq!(invocation.caller(), middle_id);
        assert_eq!(invocation.edge().id, CallId::new(0));
        assert_eq!(graph.stable_function(leaf_id), leaf);
        assert_eq!(graph.incoming_invocations(middle_id).len(), 1);
    }

    #[test]
    fn unresolved_callable_matrix_keeps_declarations_and_unrelated_calls_isolated() {
        let caller = stable_function(0);
        let unrelated_owner = stable_function(1);
        let unrelated_callees = [stable_function(2), stable_function(4)];
        let trait_method = stable_function(3);
        let mut pointer_call = call(
            0,
            7,
            CallKindFact::IndirectCall,
            CallTargetFact::OpaqueBoundary {
                description: String::from("unresolved function pointer"),
                target: None,
            },
        );
        pointer_call.indirect_kind = Some(IndirectCallKindFact::FunctionPointer);
        let mut dynamic_call = call(
            1,
            8,
            CallKindFact::IndirectCall,
            opaque_trait_declaration(trait_method, "unresolved dynamic dispatch"),
        );
        dynamic_call.indirect_kind = Some(IndirectCallKindFact::DynamicDispatch);
        let facts = artifact(vec![
            body(caller, vec![pointer_call, dynamic_call]),
            body(
                unrelated_owner,
                vec![
                    call(0, 9, CallKindFact::DirectCall, target(unrelated_callees[0])),
                    call(
                        1,
                        10,
                        CallKindFact::DirectCall,
                        target(unrelated_callees[1]),
                    ),
                ],
            ),
            body(unrelated_callees[0], Vec::new()),
            body(trait_method, Vec::new()),
            body(unrelated_callees[1], Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let pointer_call = graph
            .invocation_for_raw_call(caller, CallId::new(0))
            .unwrap();
        let dyn_call = graph
            .invocation_for_raw_call(caller, CallId::new(1))
            .unwrap();

        assert_ne!(pointer_call, dyn_call);
        for (invocation, reason) in [
            (pointer_call, UnresolvedCallTargetReason::FunctionPointer),
            (dyn_call, UnresolvedCallTargetReason::DynamicDispatch),
        ] {
            assert_eq!(
                graph.invocation(invocation).targets,
                vec![CallTarget::Unknown]
            );
            assert_eq!(
                graph.invocation(invocation).resolution(),
                InvocationResolution::Unresolved { reason }
            );
        }
        assert!(
            graph
                .invocation(pointer_call)
                .declaration_targets()
                .next()
                .is_none(),
            "a function pointer has no declaration surface"
        );
        assert_eq!(
            graph
                .invocation(dyn_call)
                .declaration_targets()
                .collect::<Vec<_>>(),
            vec![graph.function(trait_method).unwrap()]
        );
        let trait_method = graph.function(trait_method).unwrap();
        assert!(
            graph.incoming_invocations(trait_method).is_empty(),
            "a declaration is not an implementation edge for PanicEffect or SafetyEffect"
        );
        assert_eq!(
            graph.incoming_contract_visible_invocations(trait_method),
            &[dyn_call],
            "obligation tracking may propagate the declaration's surface contract"
        );
        for unrelated_target in unrelated_callees {
            let target = graph.function(unrelated_target).unwrap();
            let [invocation] = graph.incoming_invocations(target) else {
                panic!("the unrelated direct call must remain local to its own caller")
            };
            assert_eq!(
                graph.caller(*invocation),
                graph.function(unrelated_owner).unwrap()
            );
        }
    }

    #[test]
    fn standalone_declaration_target_is_comment_only_graph_edge() {
        let caller = stable_function(0);
        let declaration = stable_function(1);
        let mut unresolved_call = call(
            0,
            7,
            CallKindFact::IndirectCall,
            CallTargetFact::OpaqueBoundary {
                description: String::from("unresolved generic dispatch"),
                target: None,
            },
        );
        let CallTargetFact::Function(declaration_target) = target(declaration) else {
            unreachable!("target helper always creates a function target")
        };
        unresolved_call.declaration_target = Some(declaration_target);
        let facts = artifact(vec![body(caller, vec![unresolved_call])]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let invocation = graph
            .invocation_for_raw_call(caller, CallId::new(0))
            .expect("unresolved invocation");
        let declaration = graph
            .function(declaration)
            .expect("standalone declaration graph node");

        assert_eq!(
            graph
                .invocation(invocation)
                .declaration_targets()
                .collect::<Vec<_>>(),
            vec![declaration]
        );
        assert!(
            graph.incoming_invocations(declaration).is_empty(),
            "a declaration is not a PanicEffect or SafetyEffect target"
        );
        assert_eq!(
            graph.incoming_contract_visible_invocations(declaration),
            &[invocation],
            "obligation tracking may propagate the standalone declaration contract"
        );
    }

    #[test]
    fn const_bodies_and_their_calls_are_invocations() {
        let owner = stable_function(0);
        let inline_const = stable_function(1);
        let helper = stable_function(2);
        let facts = artifact(vec![
            body(
                owner,
                vec![call(0, 0, CallKindFact::ConstBody, target(inline_const))],
            ),
            body(
                inline_const,
                vec![call(0, 0, CallKindFact::DirectCall, target(helper))],
            ),
            body(helper, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        for (caller, callee) in [(owner, inline_const), (inline_const, helper)] {
            let callee = graph.function(callee).unwrap();
            let [invocation] = graph.incoming_invocations(callee) else {
                panic!("expected one incoming invocation")
            };
            assert_eq!(graph.stable_function(graph.caller(*invocation)), caller);
            assert_eq!(
                graph.invocation_for_raw_call(caller, CallId::new(0)),
                Some(*invocation)
            );
        }
    }

    #[test]
    fn macro_edges_do_not_propagate_and_call_macro_frames_remain_provenance() {
        let caller = stable_function(0);
        let invoked_function = stable_function(1);
        let macro_definition = stable_function(3).def_path_hash;
        let mut invoked = call(0, 0, CallKindFact::DirectCall, target(invoked_function));
        invoked.macro_expansions.push(MacroExpansionFact {
            macro_def: macro_definition,
            display_path: String::from("sample::wrapper"),
            source_range: None,
        });
        let facts = artifact(vec![
            body(caller, vec![invoked]),
            body(invoked_function, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let invocation = graph.incoming_invocations(graph.function(invoked_function).unwrap())[0];

        assert_eq!(graph.invocation(invocation).macro_provenance().len(), 1);
    }

    #[test]
    fn distinct_target_edges_share_source_macro_aliases() {
        let caller = stable_function(0);
        let first = stable_function(1);
        let second = stable_function(2);
        let macro_definition = stable_function(3).def_path_hash;
        let mut first_call = call(0, 7, CallKindFact::IndirectCall, target(first));
        first_call.macro_expansions.push(MacroExpansionFact {
            macro_def: macro_definition,
            display_path: String::from("core::wrapper"),
            source_range: None,
        });
        let mut second_call = call(1, 7, CallKindFact::IndirectCall, target(second));
        second_call.macro_expansions.push(MacroExpansionFact {
            macro_def: macro_definition,
            display_path: String::from("core::dependency::reexport::core::wrapper"),
            source_range: None,
        });
        let facts = artifact(vec![
            body(caller, vec![first_call, second_call]),
            body(first, Vec::new()),
            body(second, Vec::new()),
        ]);

        let graph =
            graph_for_all_bodies(&facts).expect("compatible macro projections at one source site");
        let invocation = graph
            .invocation_for_raw_call(caller, CallId::new(0))
            .expect("first raw call should belong to an invocation");

        let sibling = graph
            .invocation_for_raw_call(caller, CallId::new(1))
            .unwrap();
        assert_ne!(sibling, invocation);
        assert_eq!(graph.site_invocations(invocation).len(), 2);
        assert_eq!(
            graph.invocation(invocation).macro_provenance(),
            graph.invocation(sibling).macro_provenance()
        );
    }

    fn grouped_macro_panic_termination(exact_macro_call: u32) -> Option<ConcreteTermination> {
        let caller = stable_function(0);
        let panicking = stable_function(1);
        let sibling = stable_function(2);
        let macro_definition = stable_function(3).def_path_hash;
        let macro_path = |call| {
            if call == exact_macro_call {
                "core::ub_checks::assert_unsafe_precondition"
            } else {
                "core::ub_checks::precondition_alias"
            }
        };
        let mut panicking_call = call(0, 7, CallKindFact::DirectCall, target(panicking));
        panicking_call.macro_expansions.push(MacroExpansionFact {
            macro_def: macro_definition,
            display_path: macro_path(0).to_owned(),
            source_range: None,
        });
        let mut sibling_call = call(1, 7, CallKindFact::DirectCall, target(sibling));
        sibling_call.macro_expansions.push(MacroExpansionFact {
            macro_def: macro_definition,
            display_path: macro_path(1).to_owned(),
            source_range: None,
        });
        let mut panicking_body = body(panicking, Vec::new());
        panicking_body.effects.push(EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("bounds-check"),
        });
        let facts = artifact(vec![
            body(caller, vec![panicking_call, sibling_call]),
            panicking_body,
            body(sibling, Vec::new()),
        ]);
        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let annotations = AnnotationIndex::from_artifact(&facts, &graph).expect("annotation index");
        let namespaces = facts.definition_namespace_index();
        let panic_config = crate::config::EffectConfig::builder()
            .ignored_namespaces(
                crate::path_patterns::PathPatterns::new(vec![String::from(
                    "core::ub_checks::assert_unsafe_precondition",
                )])
                .expect("valid ignored namespace"),
            )
            .build();
        let (panic, panic_boundaries) = probe_concrete_effect_for::<Panic>(
            &facts,
            &graph,
            &annotations,
            &namespaces,
            &panic_config,
        )
        .expect("panic effect");
        let config = crate::config::test_config();
        let obligations = crate::effects::obligation::ObligationTracker::probe(
            &graph,
            &annotations,
            config.analysis.effect_doc_matching,
            [(EffectKey::new("panic"), &panic_boundaries)],
        );
        let tracked =
            crate::effects::obligation::TrackedEffect::new(&panic, &obligations, &panic_boundaries);
        let trace = crate::trace::trace_effect(
            &graph,
            &tracked,
            &EffectKey::new("panic"),
            &crate::trace::RootRoutes::new(&graph, &[graph.function(caller).expect("caller")]),
        );

        trace.handled().next().map(|handled| *handled.termination())
    }

    #[test]
    fn grouped_macro_panic_termination_is_independent_of_raw_call_id() {
        assert_eq!(
            grouped_macro_panic_termination(0),
            Some(ConcreteTermination::IgnoredBoundary)
        );
        assert_eq!(
            grouped_macro_panic_termination(1),
            Some(ConcreteTermination::IgnoredBoundary)
        );
    }

    #[test]
    fn exact_function_instances_keep_their_incoming_invocations_separate() {
        let generic = stable_function(0);
        let first = exact_function(generic, 1);
        let second = exact_function(generic, 2);
        let first_caller = stable_function(3);
        let second_caller = stable_function(4);
        let facts = artifact(vec![
            body(
                first_caller,
                vec![call(0, 0, CallKindFact::DirectCall, target(first))],
            ),
            body(
                second_caller,
                vec![call(0, 0, CallKindFact::DirectCall, target(second))],
            ),
            body(first, Vec::new()),
            body(second, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let first_incoming = graph.incoming_invocations(graph.function(first).unwrap());
        let second_incoming = graph.incoming_invocations(graph.function(second).unwrap());

        assert_eq!(first_incoming.len(), 1);
        assert_eq!(second_incoming.len(), 1);
        assert_eq!(
            graph.stable_function(graph.caller(first_incoming[0])),
            first_caller
        );
        assert_eq!(
            graph.stable_function(graph.caller(second_incoming[0])),
            second_caller
        );
    }

    #[test]
    fn exact_target_falls_back_to_its_available_generic_body() {
        let caller = stable_function(0);
        let generic_callee = stable_function(1);
        let exact_callee = exact_function(generic_callee, 2);
        let facts = artifact(vec![
            body(
                caller,
                vec![call(0, 0, CallKindFact::DirectCall, target(exact_callee))],
            ),
            body(generic_callee, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let generic_incoming = graph.incoming_invocations(graph.function(generic_callee).unwrap());

        assert_eq!(generic_incoming.len(), 1);
        assert!(
            graph
                .incoming_invocations(graph.function(exact_callee).unwrap())
                .is_empty()
        );
        assert_eq!(
            graph.stable_function(graph.caller(generic_incoming[0])),
            caller
        );
    }

    #[test]
    fn resolved_exact_projection_does_not_hide_unresolved_sibling() {
        let generic_caller = stable_function(0);
        let resolved_caller = exact_function(generic_caller, 1);
        let unresolved_caller = exact_function(generic_caller, 2);
        let callee = stable_function(3);
        let facts = artifact(vec![
            body(
                resolved_caller,
                vec![call(0, 7, CallKindFact::DirectCall, target(callee))],
            ),
            body(
                unresolved_caller,
                vec![call(0, 7, CallKindFact::IndirectCall, opaque())],
            ),
            body(callee, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let unresolved = graph
            .invocation_for_raw_call(unresolved_caller, CallId::new(0))
            .expect("unresolved invocation");

        assert!(graph.invocation(unresolved).is_unresolved());
    }

    #[test]
    fn source_calls_without_ranges_remain_distinct_by_call_site() {
        let source_owner = stable_function(0);
        let destination = stable_function(1);
        let facts = artifact(vec![
            body(
                source_owner,
                vec![
                    call(0, 7, CallKindFact::DirectCall, target(destination)),
                    call(1, 8, CallKindFact::IndirectCall, opaque()),
                ],
            ),
            body(destination, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let resolved = graph
            .invocation_for_raw_call(source_owner, CallId::new(0))
            .expect("resolved invocation");
        let unresolved = graph
            .invocation_for_raw_call(source_owner, CallId::new(1))
            .expect("unresolved invocation");

        assert_ne!(
            graph.canonical_source_site(resolved),
            graph.canonical_source_site(unresolved)
        );
        assert_eq!(graph.invocation_aliases(resolved), vec![resolved]);
        assert_eq!(graph.invocation_aliases(unresolved), vec![unresolved]);
        assert!(graph.invocation(unresolved).is_unresolved());
    }

    #[test]
    fn source_projection_uses_ranges_across_artifact_local_call_site_ids() {
        let generic_caller = stable_function(0);
        let exact_caller = exact_function(generic_caller, 1);
        let callee = stable_function(2);
        let mut defining_call = call(0, 7, CallKindFact::IndirectCall, opaque());
        defining_call.source_range = Some(source_range(10, 20));
        defining_call.expanded_range = Some(source_range(10, 20));
        let mut unrelated_call = call(0, 98, CallKindFact::DirectCall, target(callee));
        unrelated_call.source_range = Some(source_range(1, 2));
        unrelated_call.expanded_range = Some(source_range(1, 2));
        let mut consumer_call = call(1, 99, CallKindFact::DirectCall, target(callee));
        consumer_call.source_range = Some(source_range(10, 20));
        consumer_call.expanded_range = Some(source_range(10, 20));
        let other_caller = exact_function(generic_caller, 2);
        let mut other_call = consumer_call.clone();
        other_call.call_site = CallSiteId::new(42);
        let facts = ArtifactFacts::new(
            vec![
                body(generic_caller, vec![defining_call]),
                body(exact_caller, vec![unrelated_call, consumer_call]),
                body(other_caller, vec![other_call]),
                body(callee, Vec::new()),
            ],
            vec![source_file()],
        );

        let graph = graph_for_all_bodies(&facts).expect("invocation graph");
        let defining = graph
            .invocation_for_raw_call(generic_caller, CallId::new(0))
            .expect("defining invocation");
        let consumer = graph
            .invocation_for_raw_call(exact_caller, CallId::new(1))
            .expect("consumer invocation");

        assert_eq!(
            graph.canonical_source_site(defining),
            graph.canonical_source_site(consumer)
        );
        let other = graph
            .invocation_for_raw_call(other_caller, CallId::new(1))
            .unwrap();
        assert_eq!(
            graph.canonical_source_site(defining),
            graph.canonical_source_site(other)
        );
        assert_eq!(
            graph.invocation_aliases(defining),
            vec![defining, consumer, other]
        );
        assert_eq!(graph.invocation(consumer).edge().id, CallId::new(1));
    }

    #[test]
    fn canonical_sites_preserve_ambiguous_local_calls_and_merge_unique_replicas() {
        let owner = stable_function(0);
        let left = exact_function(owner, 1);
        let right = exact_function(owner, 2);
        let make_call = |id, site| {
            let mut edge = call(id, site, CallKindFact::IndirectCall, opaque());
            edge.source_range = Some(source_range(10, 20));
            edge
        };
        let facts = ArtifactFacts::new(
            vec![
                body(owner, vec![make_call(0, 1), make_call(1, 2)]),
                body(left, vec![make_call(0, 2), make_call(1, 2)]),
                body(right, vec![make_call(0, 3)]),
            ],
            vec![source_file()],
        );
        let graph = graph_for_all_bodies(&facts).unwrap();
        let site = |caller, id| {
            graph.canonical_source_site(
                graph
                    .invocation_for_raw_call(caller, CallId::new(id))
                    .unwrap(),
            )
        };
        assert_ne!(site(owner, 0), site(owner, 1));
        assert_ne!(site(owner, 0), site(left, 0));
        assert_ne!(site(owner, 1), site(left, 0));
        assert_eq!(site(left, 0), site(left, 1));
        assert_eq!(site(left, 0), site(right, 0));
    }

    #[test]
    fn implementation_contract_fallback_is_single_and_definition_level() {
        let generic_implementation = stable_function(0);
        let exact_implementation = exact_function(generic_implementation, 1);
        let declaration = stable_function(2);
        let exact_caller = stable_function(3);
        let unrelated_implementation = stable_function(4);
        let other_declaration = stable_function(5);
        let facts = artifact(vec![
            body(
                exact_caller,
                vec![call(
                    0,
                    7,
                    CallKindFact::DirectCall,
                    target(exact_implementation),
                )],
            ),
            body_with_contract_declaration(generic_implementation, declaration),
            body_with_contract_declaration(unrelated_implementation, other_declaration),
        ]);

        let mut graph = graph_for_all_bodies(&facts).expect("invocation graph");

        for implementation in [generic_implementation, exact_implementation] {
            let implementation = graph
                .function(implementation)
                .expect("implementation graph identity");
            assert_eq!(
                graph.contract_declaration(implementation),
                Some(declaration)
            );
        }
        assert!(graph.function(declaration).is_some());
        assert_eq!(
            graph.contract_declaration(graph.function(unrelated_implementation).unwrap()),
            Some(other_declaration),
        );
        graph
            .set_declaration_fallback(
                graph
                    .function(generic_implementation)
                    .expect("graph identity"),
                declaration,
            )
            .expect("repeated fallback");
        assert_eq!(
            graph.contract_declaration(graph.function(generic_implementation).unwrap()),
            Some(declaration),
        );

        let conflicting_implementation = stable_function(4);
        let mut implementation_call = call(
            0,
            7,
            CallKindFact::DirectCall,
            target(conflicting_implementation),
        );
        let CallTargetFact::Function(other_declaration_target) = target(other_declaration) else {
            unreachable!("target helper always creates a function target")
        };
        implementation_call.declaration_target = Some(other_declaration_target);
        let conflicting_facts = artifact(vec![
            body(exact_caller, vec![implementation_call]),
            body_with_contract_declaration(conflicting_implementation, declaration),
        ]);

        let Err(error) = graph_for_all_bodies(&conflicting_facts) else {
            panic!("one implementation cannot have two contract declarations");
        };

        assert!(
            error
                .to_string()
                .contains("has conflicting contract declarations"),
            "unexpected graph error: {error}"
        );
    }

    #[test]
    fn source_invocation_retains_distinct_desugared_declarations() {
        let caller = stable_function(0);
        let first_declaration = stable_function(1);
        let second_declaration = stable_function(2);
        let facts = artifact(vec![
            body(
                caller,
                vec![
                    call(
                        0,
                        7,
                        CallKindFact::IndirectCall,
                        opaque_trait_declaration(first_declaration, "for-loop desugaring"),
                    ),
                    call(
                        1,
                        7,
                        CallKindFact::IndirectCall,
                        opaque_trait_declaration(first_declaration, "for-loop desugaring"),
                    ),
                    call(
                        2,
                        7,
                        CallKindFact::IndirectCall,
                        opaque_trait_declaration(second_declaration, "for-loop desugaring"),
                    ),
                ],
            ),
            body(first_declaration, Vec::new()),
            body(second_declaration, Vec::new()),
        ]);

        let graph = graph_for_all_bodies(&facts)
            .expect("one desugared source site may contain several declaration calls");
        let ids = [0, 1, 2].map(|n| {
            graph
                .invocation_for_raw_call(caller, CallId::new(n))
                .unwrap()
        });
        assert_eq!(
            ids.into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
        assert_eq!(graph.site_invocations(ids[0]).len(), 3);
        assert_eq!(
            graph.incoming_contract_visible_invocations(graph.function(first_declaration).unwrap()),
            &ids[..2]
        );
        assert_eq!(
            graph
                .incoming_contract_visible_invocations(graph.function(second_declaration).unwrap()),
            &ids[2..]
        );
    }
}
