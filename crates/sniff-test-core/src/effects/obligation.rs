//! Shared obligation tracking for every concrete effect domain.

use std::collections::{BTreeMap, BTreeSet};

use crate::trace::{FunctionId, InvocationId, Propagation, TraceNodeId};

use crate::annotations::{AnnotationId, AnnotationIndex, FunctionContractAnnotation};
use crate::artifact::{CallId, EffectKey};
use crate::compiler::invocations::InvocationGraph;
use crate::config::EffectDocMatching;
use crate::contracts::normalize_requirement_name;

use super::boundaries::EffectBoundaries;
use super::concrete::ConcreteSource;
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
pub struct TrackedState {
    effect: EffectKey,
    contract: Option<ContractId>,
    invocation_guarantee: Option<crate::artifact::InvocationGuarantee>,
    // One invocation may contain concrete and declaration targets. Retaining
    // the current target lets propagation gate only the declaration edge.
    current_function: FunctionId,
    remaining: BTreeSet<usize>,
    termination: Option<TrackedTermination>,
    provenance: EffectProvenance,
}

impl TrackedState {
    pub(crate) fn operation(
        graph: &InvocationGraph,
        effect: EffectKey,
        owner: FunctionId,
        invocation_guarantee: Option<crate::artifact::InvocationGuarantee>,
    ) -> Self {
        Self {
            effect,
            contract: None,
            current_function: owner,
            invocation_guarantee,
            remaining: BTreeSet::from([0]),
            termination: None,
            provenance: EffectProvenance::new(graph, owner),
        }
    }

    pub(crate) fn documented(
        graph: &InvocationGraph,
        contract: &ObligationContract,
        caller: FunctionId,
    ) -> Self {
        Self {
            effect: contract.effect.clone(),
            contract: Some(contract.id),
            current_function: caller,
            invocation_guarantee: None,
            remaining: contract.obligations.iter().map(|id| id.index).collect(),
            termination: None,
            provenance: EffectProvenance::new(graph, caller),
        }
    }

    pub(crate) fn scope(&self) -> crate::trace::EdgeScope {
        if self.contract.is_some() {
            crate::trace::EdgeScope::Signature
        } else {
            crate::trace::EdgeScope::Body
        }
    }

    #[must_use]
    pub fn provenance(&self) -> &EffectProvenance {
        &self.provenance
    }

    pub(crate) fn termination(&self) -> Option<TrackedTermination> {
        self.termination
    }

    #[must_use]
    pub fn remaining(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        self.remaining.iter().copied()
    }

    #[must_use]
    pub const fn effect(&self) -> &EffectKey {
        &self.effect
    }

    #[must_use]
    pub const fn contract(&self) -> Option<ContractId> {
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

pub(crate) struct TraceTransition {
    pub state: TrackedState,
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
}

impl<'annotations> ObligationTracker<'annotations> {
    pub fn probe<'p>(
        graph: &'annotations InvocationGraph,
        annotations: &'annotations AnnotationIndex,
        effect_doc_matching: EffectDocMatching,
        policies: impl IntoIterator<Item = (EffectKey, &'p EffectBoundaries)>,
    ) -> Self {
        Self::probe_with_filter(graph, annotations, effect_doc_matching, policies, None)
    }

    pub fn probe_with_filter<'p>(
        graph: &'annotations InvocationGraph,
        annotations: &'annotations AnnotationIndex,
        effect_doc_matching: EffectDocMatching,
        policies: impl IntoIterator<Item = (EffectKey, &'p EffectBoundaries)>,
        source_filter: Option<(&EffectSourceFilter<'_>, &SourceFilterContext<'_>)>,
    ) -> Self {
        let source_filter = source_filter.filter(|(filter, _)| filter.is_restricted());
        let policies = policies.into_iter().collect::<BTreeMap<_, _>>();
        // Resolve each visible function once per effect, rather than expanding
        // every instance-specific annotation back to all definition aliases.
        let mut functions_by_annotation = BTreeMap::<_, BTreeSet<_>>::new();
        let mut boundary_contracts = policies
            .keys()
            .map(|effect| (effect.clone(), vec![None; graph.function_count()]))
            .collect::<BTreeMap<_, _>>();
        for function in graph.contract_visible_functions() {
            for (effect, boundaries) in &mut boundary_contracts {
                if policies[effect].is_ignored_function(function) {
                    continue;
                }
                if let Some(annotation) = annotations.effective_contract(graph, function, effect) {
                    if graph
                        .function_aliases(annotation.owner())
                        .any(|owner| policies[effect].is_ignored_function(owner))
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
        state: &mut TrackedState,
        satisfaction: &crate::artifact::AnnotationSatisfactionFact,
    ) {
        if satisfaction.reason.trim().is_empty() {
            return;
        }
        if state.contract.is_none()
            || self.effect_doc_matching == EffectDocMatching::AnyJustification
        {
            state.remaining.clear();
            return;
        }
        let matching = if let Some(requirement) = satisfaction.requirement.as_deref() {
            let normalized = normalize_requirement_name(requirement);
            self.obligations
                .iter()
                .filter_map(|(id, obligation)| {
                    (Some(id.contract) == state.contract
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
                    (Some(id.contract) == state.contract && obligation == &expected).then_some(*id)
                })
                .collect()
        };
        if let [obligation] = matching.as_slice() {
            state.remaining.remove(&obligation.index);
        }
    }

    pub(crate) fn apply_call(
        &self,
        mut next: TrackedState,
        invocation: InvocationId,
        call: Option<CallId>,
    ) -> TraceTransition {
        next.provenance.cross_invocation(self.graph, invocation);
        let call = call.filter(|_| {
            next.provenance
                .allows(self.graph, EvidenceContext::InvocationComment)
        });
        let mut markers = Vec::new();
        if let Some(call) = call {
            let effect = next.effect.clone();
            markers = self.apply_comments(
                &mut next,
                self.annotations
                    .comments_at_raw_call(invocation, call, &effect),
            );
        }
        next.current_function = self.graph.caller(invocation);
        TraceTransition {
            state: next,
            markers,
        }
    }

    pub(crate) fn apply_comments<'a>(
        &self,
        state: &mut TrackedState,
        comments: impl Iterator<Item = &'a crate::annotations::SiteCommentAnnotation>,
    ) -> Vec<AnnotationId> {
        let mut markers = Vec::new();
        for comment in comments {
            let before = state.remaining.len();
            for satisfaction in comment.satisfactions() {
                self.apply_satisfaction(state, satisfaction);
            }
            if state.remaining.len() < before {
                markers.push(comment.id());
                if state.remaining.is_empty() {
                    state.termination = Some(TrackedTermination::Justification(comment.id()));
                    break;
                }
            }
        }
        markers
    }

    fn crosses_non_applicable_declaration(
        &self,
        state: &TrackedState,
        invocation: InvocationId,
    ) -> bool {
        let Some(contract) = state.contract else {
            return false;
        };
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
                .contract(contract)
                .is_some_and(|contract| contract.applies_to(current))
    }
}

impl ObligationTracker<'_> {
    pub(crate) fn propagate(
        &self,
        boundaries: &EffectBoundaries,
        state: &TrackedState,
        invocation: InvocationId,
        call: Option<CallId>,
    ) -> Propagation<TraceTransition> {
        if state.invocation_guarantee.is_some_and(|guarantee| {
            self.graph
                .invocation_guarantees(invocation, state.current_function, guarantee)
        }) || self.crosses_non_applicable_declaration(state, invocation)
        {
            return Propagation::Ignore;
        }
        let mut next = self.apply_call(state.clone(), invocation, call);
        // A protocol guarantee applies only to the immediate payload.
        next.state.invocation_guarantee = None;
        if next.state.termination.is_none() {
            let caller = self.graph.caller(invocation);
            next.state.provenance.enter_caller(
                self.graph,
                caller,
                invocation,
                boundaries.is_trusted_function(caller),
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

pub use crate::trace::TrackedTermination;

/// One effect-domain trace containing both compiler-discovered operations and
/// documentation-derived contract carriers. `ObligationTracker` supplies the
/// shared contract semantics; the concrete policy supplies only seed-specific
/// source handling.
pub struct TrackedEffect<'effect, 'annotations, C> {
    concrete: &'effect C,
    boundaries: &'effect EffectBoundaries,
    obligations: &'effect ObligationTracker<'annotations>,
}

impl<'effect, 'annotations, C> TrackedEffect<'effect, 'annotations, C> {
    #[must_use]
    pub fn new(
        concrete: &'effect C,
        obligations: &'effect ObligationTracker<'annotations>,
        boundaries: &'effect EffectBoundaries,
    ) -> Self {
        Self {
            concrete,
            obligations,
            boundaries,
        }
    }

    #[must_use]
    pub const fn obligations(&self) -> &ObligationTracker<'annotations> {
        self.obligations
    }

    #[must_use]
    pub const fn boundaries(&self) -> &EffectBoundaries {
        self.boundaries
    }

    #[must_use]
    pub const fn concrete(&self) -> &C {
        self.concrete
    }
}
