//! Shared obligation tracking for every concrete effect domain.

use std::collections::{BTreeMap, BTreeSet};

use crate::trace::{
    EdgeScope, EffectSeed, EffectTrace, FunctionId, InvocationId, Propagation, PropagationEdge,
    RootRoutes, TerminationSite, TraceNodeId, TraceSite,
};

use crate::annotations::{AnnotationId, AnnotationIndex, FunctionContractAnnotation};
use crate::artifact::{CallId, EffectKey};
use crate::compiler::invocations::InvocationGraph;
use crate::config::EffectDocMatching;
use crate::contracts::normalize_requirement_name;

use super::provenance::{EffectProvenance, EvidenceContext};
use super::source_filter::{EffectSourceFilter, SourceFilterContext};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContractId(AnnotationId);

impl ContractId {
    #[must_use]
    pub const fn annotation(self) -> AnnotationId {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ObligationId {
    contract: ContractId,
    index: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObligationState {
    effect: EffectKey,
    contract: ContractId,
    // One invocation may contain concrete and declaration targets. Retaining
    // the current target lets propagation gate only the declaration edge.
    current_function: FunctionId,
    source_invocation: Option<InvocationId>,
    source_calls: BTreeSet<CallId>,
    remaining: BTreeSet<ObligationId>,
    termination: Option<ObligationTermination>,
    provenance: EffectProvenance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObligationTermination {
    Satisfaction(AnnotationId),
    TrustedBoundary,
    ContractBoundary,
}

impl ObligationState {
    #[must_use]
    pub fn provenance(&self) -> &EffectProvenance {
        &self.provenance
    }

    pub(crate) fn provenance_mut(&mut self) -> &mut EffectProvenance {
        &mut self.provenance
    }

    #[must_use]
    pub fn remaining(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        self.remaining.iter().map(|obligation| obligation.index)
    }

    #[must_use]
    pub const fn effect(&self) -> &EffectKey {
        &self.effect
    }

    #[must_use]
    pub const fn contract(&self) -> ContractId {
        self.contract
    }

    #[must_use]
    pub const fn source_invocation(&self) -> Option<InvocationId> {
        self.source_invocation
    }

    #[must_use]
    pub fn source_calls(&self) -> impl ExactSizeIterator<Item = CallId> + '_ {
        self.source_calls.iter().copied()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObligationMarkerUse {
    annotation: AnnotationId,
    effect: EffectKey,
    invocation: InvocationId,
    source_invocation: InvocationId,
    source_calls: BTreeSet<CallId>,
    node: TraceNodeId,
}

impl ObligationMarkerUse {
    #[must_use]
    pub const fn annotation(&self) -> AnnotationId {
        self.annotation
    }

    #[must_use]
    pub const fn invocation(&self) -> InvocationId {
        self.invocation
    }

    #[must_use]
    pub const fn source_invocation(&self) -> InvocationId {
        self.source_invocation
    }

    #[must_use]
    pub fn source_calls(&self) -> impl ExactSizeIterator<Item = CallId> + '_ {
        self.source_calls.iter().copied()
    }

    #[must_use]
    pub const fn node(&self) -> TraceNodeId {
        self.node
    }
}

struct ObligationInvocationTransition {
    state: ObligationState,
    marker_uses: Vec<ObligationMarkerUse>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObligationContract {
    id: ContractId,
    functions: BTreeSet<FunctionId>,
    effect: EffectKey,
    obligations: BTreeSet<ObligationId>,
}

impl ObligationContract {
    #[must_use]
    pub const fn id(&self) -> ContractId {
        self.id
    }

    #[must_use]
    pub fn applies_to(&self, function: FunctionId) -> bool {
        self.functions.contains(&function)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Obligation {
    Named(String),
    Structured(Vec<usize>),
    WholeContract,
}

pub struct ObligationTracker<'annotations> {
    annotations: &'annotations AnnotationIndex,
    graph: &'annotations InvocationGraph,
    contracts: Vec<ObligationContract>,
    selected_callers: Option<Vec<bool>>,
    selected_definition_contracts: Option<BTreeSet<ContractId>>,
    boundary_contracts: BTreeMap<EffectKey, Vec<Option<ContractId>>>,
    obligations: BTreeMap<ObligationId, Obligation>,
    effect_doc_matching: EffectDocMatching,
    policies: BTreeMap<EffectKey, ObligationEffectPolicy>,
}

/// Effect-provided boundary facts consumed by shared obligation propagation.
///
/// Concrete probing resolves namespace configuration into graph identities.
/// Obligation tracking reuses those identities and remains independent of the
/// concrete effect kind and its user-facing configuration.
pub struct ObligationEffectPolicy {
    const_boundary_policy: super::ConstBoundaryPolicy,
    effect: EffectKey,
    trusted_functions: BTreeSet<FunctionId>,
    ignored_functions: BTreeSet<FunctionId>,
    trusted_bodies: Option<BTreeSet<FunctionId>>,
    ignored_invocations: BTreeSet<InvocationId>,
}

impl ObligationEffectPolicy {
    #[must_use]
    pub fn with_ignored_functions(
        mut self,
        functions: impl IntoIterator<Item = FunctionId>,
    ) -> Self {
        self.ignored_functions = functions.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_trusted_bodies(mut self, bodies: impl IntoIterator<Item = FunctionId>) -> Self {
        self.trusted_bodies = Some(bodies.into_iter().collect());
        self
    }

    pub fn with_const_boundary_policy(mut self, policy: super::ConstBoundaryPolicy) -> Self {
        self.const_boundary_policy = policy;
        self
    }

    pub fn new(
        effect: EffectKey,
        trusted_functions: impl IntoIterator<Item = FunctionId>,
        ignored_invocations: impl IntoIterator<Item = InvocationId>,
    ) -> Self {
        Self {
            const_boundary_policy: super::ConstBoundaryPolicy::default(),
            effect,
            trusted_functions: trusted_functions.into_iter().collect(),
            ignored_functions: BTreeSet::new(),
            trusted_bodies: None,
            ignored_invocations: ignored_invocations.into_iter().collect(),
        }
    }
}

impl<'annotations> ObligationTracker<'annotations> {
    pub fn probe(
        graph: &'annotations InvocationGraph,
        annotations: &'annotations AnnotationIndex,
        effect_doc_matching: EffectDocMatching,
        policies: impl IntoIterator<Item = ObligationEffectPolicy>,
    ) -> Self {
        Self::probe_with_filter(graph, annotations, effect_doc_matching, policies, None)
    }

    pub fn probe_with_filter(
        graph: &'annotations InvocationGraph,
        annotations: &'annotations AnnotationIndex,
        effect_doc_matching: EffectDocMatching,
        policies: impl IntoIterator<Item = ObligationEffectPolicy>,
        source_filter: Option<(&EffectSourceFilter<'_>, &SourceFilterContext<'_>)>,
    ) -> Self {
        let source_filter = source_filter.filter(|(filter, _)| filter.is_restricted());
        let policies = policies
            .into_iter()
            .map(|policy| (policy.effect.clone(), policy))
            .collect::<BTreeMap<_, _>>();
        // Resolve each visible function once per effect, rather than expanding
        // every instance-specific annotation back to all definition aliases.
        let mut functions_by_annotation = BTreeMap::<_, BTreeSet<_>>::new();
        let mut boundary_contracts = policies
            .keys()
            .map(|effect| (effect.clone(), vec![None; graph.function_count()]))
            .collect::<BTreeMap<_, _>>();
        for function in graph.contract_visible_functions() {
            for (effect, boundaries) in &mut boundary_contracts {
                if policies[effect].ignored_functions.contains(&function) {
                    continue;
                }
                if let Some(annotation) = annotations.effective_contract(graph, function, effect) {
                    if graph
                        .function_aliases(annotation.owner())
                        .any(|owner| policies[effect].ignored_functions.contains(&owner))
                    {
                        continue;
                    }
                    boundaries[function.index()] = Some(ContractId(annotation.id()));
                    functions_by_annotation
                        .entry(annotation.id())
                        .or_default()
                        .insert(function);
                }
            }
        }
        let mut contracts = Vec::new();
        let selected_callers = source_filter.map(|(filter, context)| {
            (0..graph.function_count())
                .map(|index| {
                    filter.allows(
                        graph.stable_function(FunctionId::from_index(index)),
                        context,
                    )
                })
                .collect()
        });
        let mut selected_definition_contracts = source_filter.map(|_| BTreeSet::new());
        let mut obligations = BTreeMap::new();
        // Preserve annotation order and distinct requirement variants sharing
        // an ID; selecting targets must not change obligation construction.
        for annotation in annotations.contracts() {
            if !policies.contains_key(annotation.effect()) {
                continue;
            }
            let Some(functions) = functions_by_annotation.get(&annotation.id()) else {
                continue;
            };
            let id = ContractId(annotation.id());
            if source_filter
                .is_some_and(|(filter, context)| filter.allows(annotation.owner(), context))
            {
                selected_definition_contracts
                    .as_mut()
                    .expect("filtered contract set")
                    .insert(id);
            }
            let contract_obligations = collect_obligations(annotation, id, &mut obligations);
            contracts.push(ObligationContract {
                id,
                functions: functions.clone(),
                effect: annotation.effect().clone(),
                obligations: contract_obligations,
            });
        }
        Self {
            annotations,
            graph,
            contracts,
            selected_callers,
            selected_definition_contracts,
            boundary_contracts,
            obligations,
            effect_doc_matching,
            policies,
        }
    }

    #[must_use]
    pub fn contracts(&self) -> &[ObligationContract] {
        &self.contracts
    }

    /// Every function carrying one of this effect's contracts, in contract
    /// order. Seed states are built by [`Self::seed_at`].
    pub fn contract_sites<'a>(
        &'a self,
        effect: &'a EffectKey,
        routes: &'a RootRoutes,
    ) -> impl Iterator<Item = (ContractId, FunctionId)> + 'a {
        self.contracts
            .iter()
            .filter(move |contract| &contract.effect == effect)
            .flat_map(|contract| {
                contract
                    .functions
                    .iter()
                    .map(move |&function| (contract.id, function))
            })
            .filter(move |&(contract, function)| {
                self.source_site_allowed(contract, function, routes)
            })
    }

    /// A contract site is useful only if its first invocation can enter a
    /// selected caller. A contract without an invocation keeps its defining
    /// crate as its source.
    #[must_use]
    pub fn source_site_allowed(
        &self,
        contract: ContractId,
        function: FunctionId,
        routes: &RootRoutes,
    ) -> bool {
        let Some(selected_callers) = &self.selected_callers else {
            return true;
        };
        let mut pending = vec![function];
        let mut visited = BTreeSet::new();
        let mut has_invocation = false;
        while let Some(current) = pending.pop() {
            if !visited.insert(current) {
                continue;
            }
            for (edge, caller) in routes.parents(current, EdgeScope::Signature) {
                match edge {
                    PropagationEdge::Invocation(_) => {
                        has_invocation = true;
                        if selected_callers[caller.index()] {
                            return true;
                        }
                    }
                    PropagationEdge::TransparentBody(_) => pending.push(caller),
                    PropagationEdge::Handoff => unreachable!("routes contain no handoff edges"),
                }
            }
        }
        !has_invocation
            && self
                .selected_definition_contracts
                .as_ref()
                .is_some_and(|selected| selected.contains(&contract))
    }

    #[must_use]
    pub fn contract(&self, id: ContractId) -> Option<&ObligationContract> {
        self.contracts.iter().find(|contract| contract.id == id)
    }

    fn contract_boundary(
        &self,
        function: FunctionId,
        effect: &EffectKey,
        current: Option<&ObligationState>,
    ) -> bool {
        if current.is_some_and(|state| {
            !state
                .provenance
                .allows(self.graph, EvidenceContext::ContractBoundary)
        }) {
            return false;
        }
        let Some(contract) = self.boundary_contract(function, effect) else {
            return false;
        };
        if current
            .is_some_and(|state| state.contract == contract && state.source_invocation.is_none())
        {
            return false;
        }
        true
    }

    #[must_use]
    pub fn boundary_contract(
        &self,
        function: FunctionId,
        effect: &EffectKey,
    ) -> Option<ContractId> {
        self.boundary_contracts
            .get(effect)
            .and_then(|boundaries| boundaries[function.index()])
    }

    #[must_use]
    pub fn seed_at(
        &self,
        contract_id: ContractId,
        function: FunctionId,
        provenance: Option<EffectProvenance>,
    ) -> Option<EffectSeed<ContractId, ObligationState>> {
        let contract = self.contract(contract_id)?;
        if !contract.applies_to(function) {
            return None;
        }
        Some(EffectSeed::new(
            contract_id,
            function,
            ObligationState {
                effect: contract.effect.clone(),
                contract: contract.id,
                current_function: function,
                source_invocation: None,
                source_calls: BTreeSet::new(),
                remaining: contract.obligations.clone(),
                termination: None,
                provenance: provenance
                    .unwrap_or_else(|| EffectProvenance::new(self.graph, function)),
            },
        ))
    }

    #[must_use]
    #[cfg(test)]
    pub fn contract_count(&self, effect: &EffectKey) -> usize {
        self.contracts
            .iter()
            .filter(|contract| &contract.effect == effect)
            .count()
    }

    fn apply_satisfaction(
        &self,
        state: &mut ObligationState,
        satisfaction: &crate::artifact::AnnotationSatisfactionFact,
    ) {
        if satisfaction.reason.trim().is_empty() {
            return;
        }
        if self.effect_doc_matching == EffectDocMatching::AnyJustification {
            state.remaining.clear();
            return;
        }
        let matching = if let Some(requirement) = satisfaction.requirement.as_deref() {
            let normalized = normalize_requirement_name(requirement);
            self.obligations
                .iter()
                .filter_map(|(id, obligation)| {
                    (id.contract == state.contract
                        && matches!(obligation, Obligation::Named(name) if name == &normalized))
                    .then_some(*id)
                })
                .collect::<Vec<_>>()
        } else {
            let expected = satisfaction
                .structural_path
                .as_ref()
                .map_or(Obligation::WholeContract, |path| {
                    Obligation::Structured(path.clone())
                });
            self.obligations
                .iter()
                .filter_map(|(id, obligation)| {
                    (id.contract == state.contract && obligation == &expected).then_some(*id)
                })
                .collect()
        };
        if let [obligation] = matching.as_slice() {
            state.remaining.remove(obligation);
        }
    }

    #[must_use]
    pub fn trusts_function(&self, effect: &EffectKey, function: FunctionId) -> bool {
        self.policies
            .get(effect)
            .is_some_and(|policy| policy.trusted_functions.contains(&function))
    }

    pub fn trusts_body(&self, effect: &EffectKey, function: FunctionId) -> bool {
        self.policies
            .get(effect)
            .is_some_and(|policy| match &policy.trusted_bodies {
                Some(bodies) => bodies.contains(&function),
                None => {
                    policy.trusted_functions.contains(&function)
                        && self.graph.body_context(function)
                            == self
                                .graph
                                .stable_function(function)
                                .def_path_hash
                                .stable_crate_id()
                }
            })
    }

    #[must_use]
    pub fn is_ignored_invocation(&self, effect: &EffectKey, invocation: InvocationId) -> bool {
        self.policies
            .get(effect)
            .is_some_and(|policy| policy.ignored_invocations.contains(&invocation))
    }

    fn invocation_transition(
        &self,
        state: &ObligationState,
        invocation: InvocationId,
        node: Option<TraceNodeId>,
    ) -> Option<ObligationInvocationTransition> {
        if self.is_ignored_invocation(&state.effect, invocation) {
            return None;
        }
        let mut next = state.clone();
        next.termination = None;
        let relevant_calls = self
            .graph
            .raw_calls_reaching(invocation, state.current_function);
        if next.source_invocation.is_none() {
            next.source_invocation = Some(invocation);
            next.source_calls.extend(relevant_calls.clone());
        }
        let source_invocation = next
            .source_invocation
            .expect("an invocation transition records its source invocation");
        next.provenance.cross_invocation(self.graph, invocation);
        let mut marker_uses = Vec::new();
        let accepts_evidence = next
            .provenance
            .allows(self.graph, EvidenceContext::InvocationComment);
        for call in relevant_calls.filter(|_| accepts_evidence) {
            for comment in self
                .annotations
                .comments_at_raw_call(invocation, call, &state.effect)
            {
                let before = next.remaining.len();
                for satisfaction in comment.satisfactions() {
                    self.apply_satisfaction(&mut next, satisfaction);
                }
                if next.remaining.len() < before
                    && let Some(node) = node
                {
                    marker_uses.push(ObligationMarkerUse {
                        annotation: comment.id(),
                        effect: state.effect.clone(),
                        invocation,
                        source_invocation,
                        source_calls: next.source_calls.clone(),
                        node,
                    });
                }
                if before > 0 && next.remaining.is_empty() {
                    next.termination = Some(ObligationTermination::Satisfaction(comment.id()));
                }
            }
        }
        Some(ObligationInvocationTransition {
            state: next,
            marker_uses,
        })
    }

    fn crosses_non_applicable_declaration(
        &self,
        state: &ObligationState,
        invocation: InvocationId,
    ) -> bool {
        let invocation = self.graph.invocation(invocation);
        let current = state.current_function;
        let is_concrete_edge = invocation
            .function_targets()
            .any(|target| target == current);
        let is_declaration_edge = invocation
            .declaration_targets()
            .any(|target| target == current);

        !is_concrete_edge
            && is_declaration_edge
            && !self
                .contract(state.contract)
                .is_some_and(|contract| contract.applies_to(current))
    }

    #[cfg(test)]
    #[must_use]
    pub fn marker_uses(
        &self,
        trace: &EffectTrace<ContractId, ObligationState, ObligationTermination>,
    ) -> Vec<ObligationMarkerUse> {
        let nodes = trace.nodes().collect::<Vec<_>>();
        let mut uses = Vec::new();
        for edge in trace.edges() {
            let PropagationEdge::Invocation(invocation) = edge.propagation() else {
                continue;
            };
            if let Some(transition) = self.invocation_transition(
                nodes[edge.from().index()].state(),
                invocation,
                Some(edge.from()),
            ) {
                uses.extend(transition.marker_uses);
            }
        }
        for handled in trace.handled() {
            let (Some(node), TerminationSite::Invocation(invocation)) =
                (handled.node(), handled.site())
            else {
                continue;
            };
            if let Some(transition) =
                self.invocation_transition(nodes[node.index()].state(), *invocation, Some(node))
            {
                uses.extend(transition.marker_uses);
            }
        }
        uses.sort();
        uses.dedup();
        uses
    }
}

impl ObligationTracker<'_> {
    #[must_use]
    pub fn propagate(
        &self,
        state: &ObligationState,
        edge: PropagationEdge,
    ) -> Propagation<ObligationState> {
        if self
            .policies
            .get(&state.effect)
            .is_some_and(|policy| !policy.const_boundary_policy.allows(edge, self.graph))
        {
            return Propagation::Ignore;
        }
        let mut next = if let PropagationEdge::Invocation(invocation) = edge {
            if state.source_invocation.is_none()
                && self.selected_callers.as_ref().is_some_and(|selected| {
                    !selected[self.graph.invocation(invocation).caller().index()]
                })
            {
                return Propagation::Ignore;
            }
            if self.crosses_non_applicable_declaration(state, invocation) {
                return Propagation::Ignore;
            }
            let Some(transition) = self.invocation_transition(state, invocation, None) else {
                return Propagation::Ignore;
            };
            let next = transition.state;
            // The callsite belongs to the trusted implementation, so its
            // explicit evidence is interpreted before opacity stops any
            // remaining obligations at the parent function boundary.
            if matches!(
                next.termination,
                Some(ObligationTermination::Satisfaction(_))
            ) {
                return Propagation::Follow(next);
            }
            next
        } else {
            let mut next = state.clone();
            next.termination = None;
            next
        };
        let parent = match edge {
            PropagationEdge::Invocation(invocation) => self.graph.invocation(invocation).caller(),
            PropagationEdge::TransparentBody(edge) => self.graph.transparent_parent(edge),
            PropagationEdge::Handoff => unreachable!("handoff edges are not propagated"),
        };
        if self.policies[&state.effect]
            .ignored_functions
            .contains(&parent)
        {
            return Propagation::Ignore;
        }
        next.current_function = parent;
        next.provenance
            .enter(self.graph, parent, self.trusts_body(&state.effect, parent));
        Propagation::Follow(next)
    }

    #[must_use]
    pub fn terminate(
        &self,
        state: &ObligationState,
        site: TraceSite<'_, ContractId>,
    ) -> Option<ObligationTermination> {
        match site {
            TraceSite::Function(function)
                if self.contract_boundary(function, &state.effect, Some(state)) =>
            {
                Some(ObligationTermination::ContractBoundary)
            }
            TraceSite::Invocation(_)
                if matches!(
                    state.termination,
                    Some(ObligationTermination::Satisfaction(_))
                ) =>
            {
                state.termination
            }
            TraceSite::Function(_) | TraceSite::Source(_) | TraceSite::Invocation(_) => None,
        }
    }
}

fn collect_obligations(
    annotation: &FunctionContractAnnotation,
    contract: ContractId,
    obligations: &mut BTreeMap<ObligationId, Obligation>,
) -> BTreeSet<ObligationId> {
    if annotation.requirements().is_empty() {
        let id = ObligationId { contract, index: 0 };
        obligations.insert(id, Obligation::WholeContract);
        return BTreeSet::from([id]);
    }
    annotation
        .requirements()
        .iter()
        .enumerate()
        .map(|(index, requirement)| {
            let id = ObligationId { contract, index };
            let obligation = if requirement.name.is_empty() {
                Obligation::Structured(requirement.structural_path.clone())
            } else {
                Obligation::Named(normalize_requirement_name(&requirement.name))
            };
            obligations.insert(id, obligation);
            id
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrackedOrigin<O> {
    Concrete(O),
    Contract(ContractId),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TrackedState<S> {
    Concrete(S),
    Obligation(ObligationState),
}

impl<S> TrackedState<S> {
    #[must_use]
    pub const fn obligation(&self) -> Option<&ObligationState> {
        match self {
            Self::Concrete(_) => None,
            Self::Obligation(state) => Some(state),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackedTermination<T> {
    Concrete(T),
    Obligation(ObligationTermination),
    ContractBoundary,
}

/// One effect-domain trace containing both compiler-discovered operations and
/// documentation-derived contract carriers. `ObligationTracker` supplies the
/// shared contract semantics; the concrete policy supplies only seed-specific
/// source handling.
pub struct TrackedEffect<'effect, 'annotations, C> {
    concrete: &'effect C,
    obligations: &'effect ObligationTracker<'annotations>,
}

impl<'effect, 'annotations, C> TrackedEffect<'effect, 'annotations, C> {
    #[must_use]
    pub fn new(
        concrete: &'effect C,
        obligations: &'effect ObligationTracker<'annotations>,
        _effect: EffectKey,
    ) -> Self {
        Self {
            concrete,
            obligations,
        }
    }

    #[must_use]
    pub const fn obligations(&self) -> &ObligationTracker<'annotations> {
        self.obligations
    }

    #[must_use]
    pub const fn concrete(&self) -> &C {
        self.concrete
    }

    /// Returns every justification that consumed at least one contract
    /// requirement in this domain's unified trace.
    #[must_use]
    pub fn obligation_marker_uses<O: Clone, S, T>(
        &self,
        trace: &EffectTrace<TrackedOrigin<O>, TrackedState<S>, TrackedTermination<T>>,
    ) -> Vec<ObligationMarkerUse> {
        if !self.obligations.annotations.has_site_comments() {
            return Vec::new();
        }
        let nodes = trace.nodes().collect::<Vec<_>>();
        let mut uses = Vec::new();
        for edge in trace.edges() {
            let PropagationEdge::Invocation(invocation) = edge.propagation() else {
                continue;
            };
            let TrackedState::Obligation(state) = nodes[edge.from().index()].state() else {
                continue;
            };
            if let Some(transition) =
                self.obligations
                    .invocation_transition(state, invocation, Some(edge.from()))
            {
                uses.extend(transition.marker_uses);
            }
        }
        for handled in trace.handled() {
            let (Some(node), TerminationSite::Invocation(invocation)) =
                (handled.node(), handled.site())
            else {
                continue;
            };
            let TrackedState::Obligation(state) = nodes[node.index()].state() else {
                continue;
            };
            if let Some(transition) =
                self.obligations
                    .invocation_transition(state, *invocation, Some(node))
            {
                uses.extend(transition.marker_uses);
            }
        }
        uses.sort();
        uses.dedup();
        uses
    }
}
