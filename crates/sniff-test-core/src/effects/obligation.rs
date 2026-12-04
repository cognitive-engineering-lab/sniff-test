//! Shared obligation tracking for every concrete effect domain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::trace::{FunctionId, InvocationId, Propagation, TraceNodeId};

use crate::annotations::{AnnotationId, AnnotationIndex, FunctionContractAnnotation};
use crate::artifact::{CallId, EffectKey};
use crate::compiler::invocations::InvocationGraph;
use crate::config::EffectDocMatching;
use crate::contracts::normalize_requirement_name;

use super::concrete::{ConcreteEffectState, ConcreteSource, ConcreteTermination};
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
    remaining: BTreeSet<ObligationId>,
    termination: Option<ObligationTermination>,
    provenance: EffectProvenance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObligationTermination {
    Satisfaction(AnnotationId),
    TrustedBoundary,
}

impl ObligationState {
    #[must_use]
    pub fn provenance(&self) -> &EffectProvenance {
        &self.provenance
    }

    pub(crate) fn termination(&self) -> Option<ObligationTermination> {
        self.termination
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum MarkerContext {
    OriginatingCall {
        target: FunctionId,
        root: FunctionId,
    },
    Node(TraceNodeId),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObligationMarkerUse {
    pub(crate) annotation: AnnotationId,
    pub(crate) invocation: InvocationId,
    pub(crate) call: Option<CallId>,
    pub(crate) source_invocation: InvocationId,
    pub(crate) source_call: Option<CallId>,
    pub(crate) context: MarkerContext,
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
        self.source_call.into_iter()
    }
}

pub(crate) struct ObligationTransition {
    pub state: ObligationState,
    pub markers: Vec<AnnotationId>,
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
    effect: EffectKey,
    trusted_functions: BTreeSet<FunctionId>,
    ignored_functions: BTreeSet<FunctionId>,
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

    pub fn new(
        effect: EffectKey,
        trusted_functions: impl IntoIterator<Item = FunctionId>,
        ignored_invocations: impl IntoIterator<Item = InvocationId>,
    ) -> Self {
        Self {
            effect,
            trusted_functions: trusted_functions.into_iter().collect(),
            ignored_functions: BTreeSet::new(),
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
    /// order.
    pub fn contract_sites<'a>(
        &'a self,
        effect: &'a EffectKey,
    ) -> impl Iterator<Item = (&'a ObligationContract, FunctionId)> + 'a {
        self.contracts
            .iter()
            .filter(move |contract| &contract.effect == effect)
            .flat_map(|contract| {
                contract
                    .functions
                    .iter()
                    .map(move |&function| (contract, function))
            })
    }

    pub(crate) fn caller_selected(&self, caller: FunctionId) -> bool {
        self.selected_callers
            .as_ref()
            .is_none_or(|selected| selected[caller.index()])
    }

    #[must_use]
    pub fn contract(&self, id: ContractId) -> Option<&ObligationContract> {
        self.contracts.iter().find(|contract| contract.id == id)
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

    #[must_use]
    pub fn is_ignored_invocation(&self, effect: &EffectKey, invocation: InvocationId) -> bool {
        self.policies
            .get(effect)
            .is_some_and(|policy| policy.ignored_invocations.contains(&invocation))
    }

    fn apply_call(
        &self,
        mut next: ObligationState,
        invocation: InvocationId,
        call: Option<CallId>,
    ) -> Option<ObligationTransition> {
        if self.is_ignored_invocation(&next.effect, invocation) {
            return None;
        }
        next.termination = None;
        next.provenance.cross_invocation(self.graph, invocation);
        let mut markers = Vec::new();
        let accepts_evidence = next
            .provenance
            .allows(self.graph, EvidenceContext::InvocationComment);
        if let Some(call) = call.filter(|_| accepts_evidence) {
            for comment in self
                .annotations
                .comments_at_raw_call(invocation, call, &next.effect)
            {
                let before = next.remaining.len();
                for satisfaction in comment.satisfactions() {
                    self.apply_satisfaction(&mut next, satisfaction);
                }
                if next.remaining.len() < before {
                    markers.push(comment.id());
                }
                if before > 0 && next.remaining.is_empty() {
                    next.termination = Some(ObligationTermination::Satisfaction(comment.id()));
                }
            }
        }
        let caller = self.graph.caller(invocation);
        if next.termination.is_none()
            && self.policies[&next.effect]
                .ignored_functions
                .contains(&caller)
        {
            return None;
        }
        next.current_function = caller;
        Some(ObligationTransition {
            state: next,
            markers,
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
}

impl ObligationTracker<'_> {
    pub(crate) fn start_invocation(
        &self,
        contract: &ObligationContract,
        invocation: InvocationId,
        call: Option<CallId>,
    ) -> Option<ObligationTransition> {
        let caller = self.graph.caller(invocation);
        let state = ObligationState {
            effect: contract.effect.clone(),
            contract: contract.id,
            current_function: caller,
            remaining: contract.obligations.clone(),
            termination: None,
            provenance: EffectProvenance::new(self.graph, caller),
        };
        self.apply_call(state, invocation, call)
    }

    pub(crate) fn propagate(
        &self,
        state: &ObligationState,
        invocation: InvocationId,
        call: Option<CallId>,
    ) -> Propagation<ObligationTransition> {
        if self.crosses_non_applicable_declaration(state, invocation) {
            return Propagation::Ignore;
        }
        let Some(mut next) = self.apply_call(state.clone(), invocation, call) else {
            return Propagation::Ignore;
        };
        if next.state.termination.is_none() {
            let caller = self.graph.caller(invocation);
            next.state.provenance.enter_caller(
                self.graph,
                caller,
                invocation,
                self.trusts_function(&state.effect, caller),
            );
        }
        Propagation::Follow(next)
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
pub enum TrackedOrigin {
    Concrete(ConcreteSource),
    DocumentedInvocation {
        contract: ContractId,
        invocation: InvocationId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TrackedState {
    Concrete(ConcreteEffectState),
    Obligation(Arc<ObligationState>),
}

impl TrackedState {
    #[must_use]
    pub fn obligation(&self) -> Option<&ObligationState> {
        match self {
            Self::Concrete(_) => None,
            Self::Obligation(state) => Some(state),
        }
    }

    #[must_use]
    pub fn provenance(&self) -> &EffectProvenance {
        match self {
            Self::Concrete(state) => state.provenance(),
            Self::Obligation(state) => state.provenance(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackedTermination {
    Concrete(ConcreteTermination),
    Obligation(ObligationTermination),
    ContractBoundary,
}

impl TrackedTermination {
    #[must_use]
    pub const fn trusted_boundary(state: &TrackedState) -> Self {
        match state {
            TrackedState::Concrete(_) => Self::Concrete(ConcreteTermination::TrustedBoundary),
            TrackedState::Obligation(_) => Self::Obligation(ObligationTermination::TrustedBoundary),
        }
    }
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
}
