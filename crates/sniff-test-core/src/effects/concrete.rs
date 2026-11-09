//! Shared tracking for compiler-discovered concrete effect seeds.

use std::collections::{BTreeMap, BTreeSet};

use crate::trace::{EffectSeed, FunctionId, InvocationId, Propagation, PropagationEdge, TraceSite};

use super::source_filter::{EffectSourceFilter, SourceFilterContext};
use crate::annotations::{AnnotationId, AnnotationIndex, SiteCommentAnnotation};
use crate::artifact::{
    ArtifactFacts, CallId, DefinitionNamespaceIndex, EffectFact, EffectId, EffectKey,
    FunctionId as StableFunctionId, MacroExpansionFact, same_macro_provenance,
};
use crate::compiler::invocations::InvocationGraph;
use crate::path_patterns::PathPatterns;

use super::provenance::{EffectProvenance, EvidenceContext};
use super::{Effect, InvocationSourceBranch, ProbeError};
use crate::config::EffectConfig;

/// Stable location of one compiler-discovered effect source.
///
/// The active tracker supplies the effect domain. The source itself only
/// needs enough identity to keep traces distinct and resolve source evidence
/// and diagnostics back to compiler facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConcreteSource {
    Invocation {
        invocation: InvocationId,
        call: CallId,
    },
    Effect {
        owner: StableFunctionId,
        effect: EffectId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConcreteEffectSeed {
    source: ConcreteSource,
    owner: FunctionId,
    invocation_guarantee: Option<crate::artifact::InvocationGuarantee>,
}

impl ConcreteEffectSeed {
    #[must_use]
    pub const fn new(source: ConcreteSource, owner: FunctionId) -> Self {
        Self {
            source,
            owner,
            invocation_guarantee: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyPolicy {
    Include,
    TrustedBoundary,
    Ignore,
}

/// Framework-derived view of the common effect configuration.
struct ConcreteProbePolicy<'config> {
    ignored: &'config PathPatterns,
    trusted: &'config PathPatterns,
}

impl<'config> ConcreteProbePolicy<'config> {
    fn from_config(config: &'config EffectConfig) -> Self {
        Self {
            ignored: config.ignored_namespaces(),
            trusted: config.trusted_boundary_namespaces(),
        }
    }

    fn body_policy(&self, candidates: &[String]) -> BodyPolicy {
        if self.ignored.best_candidates_match(candidates).is_some() {
            return BodyPolicy::Ignore;
        }
        if self.trusted.best_candidates_match(candidates).is_some() {
            BodyPolicy::TrustedBoundary
        } else {
            BodyPolicy::Include
        }
    }

    fn ignores_macro_path(&self, path: &str) -> bool {
        self.ignored.best_match(path).is_some()
    }
}

/// Resolves preliminary sources through shared function, macro, and boundary
/// policy before constructing a domain's concrete effect tracker.
struct ConcreteSeedCollector<'a, 'policy> {
    graph: &'a InvocationGraph,
    policy: ConcreteProbePolicy<'policy>,
    seeds: Vec<ConcreteEffectSeed>,
    trusted_functions: BTreeSet<FunctionId>,
    ignored_functions: BTreeSet<FunctionId>,
    macro_ignored_sources: BTreeSet<ConcreteSource>,
    ignored_invocations: BTreeSet<InvocationId>,
    invocation_sources: BTreeMap<InvocationId, Vec<InvocationSourceBranch>>,
}

impl<'a, 'policy> ConcreteSeedCollector<'a, 'policy> {
    fn new(graph: &'a InvocationGraph, config: &'policy EffectConfig) -> Self {
        let policy = ConcreteProbePolicy::from_config(config);
        let ignored_invocations = graph
            .invocations()
            .filter(|invocation| {
                invocation.is_suppressed_by_compiler_context()
                    || invocation
                        .macro_provenance()
                        .iter()
                        .any(|frame| policy.ignores_macro_path(&frame.display_path))
            })
            .map(crate::compiler::invocations::Invocation::id)
            .collect();
        Self {
            graph,
            policy,
            seeds: Vec::new(),
            trusted_functions: BTreeSet::new(),
            ignored_functions: BTreeSet::new(),
            macro_ignored_sources: BTreeSet::new(),
            ignored_invocations,
            invocation_sources: BTreeMap::new(),
        }
    }

    fn filter_owner(
        &mut self,
        function: StableFunctionId,
        candidates: &[String],
        domain_name: &str,
    ) -> Result<Option<FunctionId>, ProbeError> {
        let body_policy = self.policy.body_policy(candidates);
        if body_policy == BodyPolicy::Ignore {
            self.ignored_functions
                .extend(self.graph.function_aliases(function));
            return Ok(None);
        }
        let owner = self.graph.function(function).ok_or_else(|| {
            ProbeError::new(format!(
                "{domain_name} source owner {function:?} is missing from the invocation graph"
            ))
        })?;
        if body_policy == BodyPolicy::TrustedBoundary {
            self.trusted_functions
                .extend(self.graph.function_aliases(function));
        }
        Ok(Some(owner))
    }

    fn push_effect(
        &mut self,
        function: StableFunctionId,
        effect: EffectId,
        owner: FunctionId,
        macro_expansions: &[MacroExpansionFact],
        invocation_guarantee: Option<crate::artifact::InvocationGuarantee>,
    ) {
        let source = ConcreteSource::Effect {
            owner: function,
            effect,
        };
        self.push_source(source, owner, macro_expansions);
        self.seeds
            .last_mut()
            .expect("source was just inserted")
            .invocation_guarantee = invocation_guarantee;
    }

    fn push_invocation(&mut self, invocation: InvocationId, branch: InvocationSourceBranch) {
        let source = ConcreteSource::Invocation {
            invocation,
            call: branch.edge().id,
        };
        self.push_source(
            source,
            self.graph.invocation(invocation).caller(),
            &branch.edge().macro_expansions,
        );
        self.invocation_sources
            .entry(invocation)
            .or_default()
            .push(branch);
    }

    fn push_source(
        &mut self,
        source: ConcreteSource,
        owner: FunctionId,
        macro_expansions: &[MacroExpansionFact],
    ) {
        if macro_expansions
            .iter()
            .any(|frame| self.policy.ignores_macro_path(&frame.display_path))
        {
            self.macro_ignored_sources.insert(source);
        }
        self.seeds.push(ConcreteEffectSeed::new(source, owner));
    }

    fn finish(
        self,
        annotations: &'a AnnotationIndex,
        effect: EffectKey,
        policy: super::ConstBoundaryPolicy,
    ) -> ConcreteEffect<'a> {
        ConcreteEffect::new(
            annotations,
            self.graph,
            policy,
            effect,
            self.seeds,
            self.trusted_functions,
            self.ignored_functions,
            self.macro_ignored_sources,
            self.ignored_invocations,
            self.invocation_sources,
        )
    }
}

/// Discovers concrete sources for any effect using one framework-owned walk.
pub fn probe_concrete_effect<'annotations>(
    artifact: &ArtifactFacts,
    graph: &'annotations InvocationGraph,
    annotations: &'annotations AnnotationIndex,
    namespaces: &DefinitionNamespaceIndex,
    domain: &dyn Effect,
) -> Result<ConcreteEffect<'annotations>, ProbeError> {
    probe_concrete_effect_with_filter(artifact, graph, annotations, namespaces, domain, None)
}

pub fn probe_concrete_effect_with_filter<'annotations>(
    artifact: &ArtifactFacts,
    graph: &'annotations InvocationGraph,
    annotations: &'annotations AnnotationIndex,
    namespaces: &DefinitionNamespaceIndex,
    domain: &dyn Effect,
    source_filter: Option<(&EffectSourceFilter<'_>, &SourceFilterContext<'_>)>,
) -> Result<ConcreteEffect<'annotations>, ProbeError> {
    let mut seeds = ConcreteSeedCollector::new(graph, domain.config());
    // Callable declarations may expose contracts without an included body.
    // Resolve ignore policy for those surfaces as well as concrete bodies.
    for function in graph.contract_visible_functions() {
        for definition in [
            Some(graph.stable_function(function)),
            graph.contract_declaration(function),
        ]
        .into_iter()
        .flatten()
        {
            if seeds.policy.body_policy(namespaces.candidates(definition)) == BodyPolicy::Ignore {
                seeds
                    .ignored_functions
                    .extend(graph.function_aliases(definition));
            }
        }
    }
    for body in graph.included_body_facts(artifact) {
        let Some(owner) = seeds.filter_owner(
            body.function,
            namespaces.candidates(body.function),
            domain.key().as_str(),
        )?
        else {
            continue;
        };
        // Preserve ignored and trusted body policy above even when this body
        // contributes no selected source seeds.
        if source_filter.is_some_and(|(filter, context)| !filter.allows(body.function, context)) {
            continue;
        }

        for effect in &body.effects {
            if effect.effect != *domain.key() {
                continue;
            }
            for projected_owner in projected_owners(artifact, graph, body.function, owner, effect) {
                seeds.push_effect(
                    body.function,
                    effect.id,
                    projected_owner,
                    &effect.macro_expansions,
                    domain
                        .metadata()
                        .invocation_guarantees
                        .iter()
                        .find_map(|(kind, guarantee)| {
                            (*kind == effect.kind.as_str()).then_some(*guarantee)
                        }),
                );
            }
        }

        for call in &body.calls {
            if !call
                .invocation_effects
                .iter()
                .any(|source| source.effect == *domain.key())
            {
                continue;
            }
            if let Some(invocation) = graph.invocation_for_raw_call(body.function, call.id) {
                seeds.push_invocation(
                    invocation,
                    InvocationSourceBranch::new(
                        call.clone(),
                        call.target.function_target().cloned(),
                    ),
                );
            }
        }
    }
    let mut concrete = seeds.finish(
        annotations,
        domain.key().clone(),
        domain.metadata().const_boundary_policy,
    );
    let trusted_contexts = namespaces
        .iter()
        .filter_map(|(definition, candidates)| {
            candidates
                .iter()
                .filter(|path| !path.contains("::"))
                .any(|path| {
                    domain
                        .config()
                        .trusted_boundary_namespaces()
                        .best_match(path)
                        .is_some()
                })
                .then_some(definition.stable_crate_id())
        })
        .collect::<BTreeSet<_>>();
    concrete.trusted_bodies = (0..graph.function_count())
        .map(FunctionId::from_index)
        .filter(|&function| {
            super::provenance::body_context_is_trusted(
                graph,
                function,
                |f| concrete.is_trusted_function(f),
                |context| trusted_contexts.contains(&context),
            )
        })
        .collect();
    Ok(concrete)
}

#[cfg(test)]
pub fn probe_concrete_effect_for<'annotations, E: super::EffectSpec>(
    artifact: &ArtifactFacts,
    graph: &'annotations InvocationGraph,
    annotations: &'annotations AnnotationIndex,
    namespaces: &DefinitionNamespaceIndex,
    config: &EffectConfig,
) -> Result<ConcreteEffect<'annotations>, ProbeError> {
    let effect = super::effect::<E>(config);
    probe_concrete_effect(artifact, graph, annotations, namespaces, effect.as_ref())
}

fn projected_owners(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    function: StableFunctionId,
    owner: FunctionId,
    effect: &EffectFact,
) -> Vec<FunctionId> {
    if function.instance_hash.is_some() {
        return vec![owner];
    }
    graph
        .function_aliases(function)
        .filter(|alias| {
            *alias == owner
                || !artifact
                    .function_body(graph.stable_function(*alias))
                    .is_some_and(|candidate| {
                        candidate
                            .effects
                            .iter()
                            .any(|candidate| same_materialized_effect(candidate, effect))
                    })
        })
        .collect()
}

fn same_materialized_effect(left: &EffectFact, right: &EffectFact) -> bool {
    left.effect == right.effect
        && left.kind == right.kind
        && left.effect_group == right.effect_group
        && left.source_range == right.source_range
        && left.expanded_range == right.expanded_range
        && same_macro_provenance(&left.macro_expansions, &right.macro_expansions)
}

#[cfg(test)]
mod probe_policy_tests {
    use crate::config::EffectConfig;
    use crate::path_patterns::PathPatterns;

    use super::{BodyPolicy, ConcreteProbePolicy};

    fn patterns(values: &[&str]) -> PathPatterns {
        PathPatterns::new(values.iter().map(|value| (*value).to_owned()).collect())
            .expect("test paths should be valid")
    }

    #[test]
    fn common_body_policy_is_derived_from_effect_config() {
        let safety = EffectConfig {
            ignored_namespaces: patterns(&["ignored::**"]),
            trusted_boundary_namespaces: patterns(&["trusted::**"]),
            ..crate::config::test_config().effect("safety").clone()
        };
        let policy = ConcreteProbePolicy::from_config(&safety);

        assert_eq!(
            policy.body_policy(&[String::from("ordinary::function")]),
            BodyPolicy::Include
        );
        assert_eq!(
            policy.body_policy(&[String::from("trusted::function")]),
            BodyPolicy::TrustedBoundary
        );
        assert_eq!(
            policy.body_policy(&[String::from("ignored::function")]),
            BodyPolicy::Ignore
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConcreteEffectState {
    source_owner: FunctionId,
    invocation_guarantee: Option<crate::artifact::InvocationGuarantee>,
    current_function: FunctionId,
    invocation_justification: Option<AnnotationId>,
    provenance: EffectProvenance,
}

impl ConcreteEffectState {
    #[must_use]
    pub fn new(owner: FunctionId, graph: &InvocationGraph) -> Self {
        Self {
            source_owner: owner,
            invocation_guarantee: None,
            current_function: owner,
            invocation_justification: None,
            provenance: EffectProvenance::new(graph, owner),
        }
    }

    #[must_use]
    pub fn provenance(&self) -> &EffectProvenance {
        &self.provenance
    }

    pub(crate) fn provenance_mut(&mut self) -> &mut EffectProvenance {
        &mut self.provenance
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConcreteTermination {
    Justification(AnnotationId),
    TrustedBoundary,
    IgnoredBoundary,
}

/// Framework-owned propagation policy for one concrete effect domain.
///
/// Effect definitions construct seeds and boundary sets. This type provides
/// the common graph propagation and justification termination semantics.
pub struct ConcreteEffect<'annotations> {
    pub(crate) const_boundary_policy: super::ConstBoundaryPolicy,
    annotations: &'annotations AnnotationIndex,
    graph: &'annotations InvocationGraph,
    effect: EffectKey,
    seeds: Vec<EffectSeed<ConcreteSource, ConcreteEffectState>>,
    trusted_functions: BTreeSet<FunctionId>,
    trusted_bodies: BTreeSet<FunctionId>,
    ignored_functions: BTreeSet<FunctionId>,
    macro_ignored_sources: BTreeSet<ConcreteSource>,
    ignored_invocations: BTreeSet<InvocationId>,
    invocation_sources: BTreeMap<InvocationId, Vec<InvocationSourceBranch>>,
}

impl<'annotations> ConcreteEffect<'annotations> {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        annotations: &'annotations AnnotationIndex,
        graph: &'annotations InvocationGraph,
        const_boundary_policy: super::ConstBoundaryPolicy,
        effect: EffectKey,
        seeds: Vec<ConcreteEffectSeed>,
        trusted_functions: BTreeSet<FunctionId>,
        ignored_functions: BTreeSet<FunctionId>,
        macro_ignored_sources: BTreeSet<ConcreteSource>,
        ignored_invocations: BTreeSet<InvocationId>,
        invocation_sources: BTreeMap<InvocationId, Vec<InvocationSourceBranch>>,
    ) -> Self {
        let seeds = seeds
            .into_iter()
            .map(|seed| {
                let mut state = ConcreteEffectState::new(seed.owner, graph);
                state.invocation_guarantee = seed.invocation_guarantee;
                EffectSeed::new(seed.source, seed.owner, state)
            })
            .collect();
        Self {
            const_boundary_policy,
            annotations,
            graph,
            effect,
            seeds,
            trusted_bodies: trusted_functions
                .iter()
                .copied()
                .filter(|&f| {
                    graph.body_context(f)
                        == graph.stable_function(f).def_path_hash.stable_crate_id()
                })
                .collect(),
            trusted_functions,
            ignored_functions,
            macro_ignored_sources,
            ignored_invocations,
            invocation_sources,
        }
    }

    #[must_use]
    #[cfg(test)]
    pub fn source_count(&self) -> usize {
        self.seeds.len()
    }

    #[must_use]
    pub fn is_opaque_on_path(&self, function: FunctionId, path: &EffectProvenance) -> bool {
        self.ignored_functions.contains(&function)
            || (path.at_entry(function)
                && self.is_trusted_function(function)
                && path.allows(self.graph, EvidenceContext::TrustedBoundary { function }))
    }

    #[must_use]
    pub fn is_trusted_function(&self, function: FunctionId) -> bool {
        self.trusted_functions.contains(&function)
    }

    pub fn is_trusted_body(&self, function: FunctionId) -> bool {
        self.trusted_bodies.contains(&function)
    }

    pub fn trusted_bodies(&self) -> impl Iterator<Item = FunctionId> + '_ {
        self.trusted_bodies.iter().copied()
    }

    pub fn trusted_functions(&self) -> impl Iterator<Item = FunctionId> + '_ {
        self.trusted_functions.iter().copied()
    }

    pub fn ignored_functions(&self) -> impl Iterator<Item = FunctionId> + '_ {
        self.ignored_functions.iter().copied()
    }

    #[must_use]
    pub fn is_ignored_invocation(&self, invocation: InvocationId) -> bool {
        self.ignored_invocations.contains(&invocation)
    }

    pub fn ignored_invocations(&self) -> impl Iterator<Item = InvocationId> + '_ {
        self.ignored_invocations.iter().copied()
    }

    #[must_use]
    pub fn invocation_sources(&self, invocation: InvocationId) -> &[InvocationSourceBranch] {
        self.invocation_sources
            .get(&invocation)
            .map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn invocation_source(
        &self,
        invocation: InvocationId,
        call: CallId,
    ) -> Option<&InvocationSourceBranch> {
        self.invocation_sources(invocation)
            .iter()
            .find(|source| source.edge().id == call)
    }

    fn raw_call_justification(
        &self,
        invocation: InvocationId,
        call: CallId,
    ) -> Option<AnnotationId> {
        self.annotations
            .comments_at_raw_call(invocation, call, &self.effect)
            .find(|comment| comment.has_justification())
            .map(SiteCommentAnnotation::id)
    }

    fn invocation_justification(
        &self,
        invocation: InvocationId,
        target: FunctionId,
    ) -> Option<AnnotationId> {
        let mut calls = self.graph.raw_calls_reaching(invocation, target);
        let selected = self.raw_call_justification(invocation, calls.next()?)?;
        for call in calls {
            self.raw_call_justification(invocation, call)?;
        }
        Some(selected)
    }
}

impl ConcreteEffect<'_> {
    fn source_justification(&self, source: ConcreteSource) -> Option<AnnotationId> {
        match source {
            ConcreteSource::Invocation { invocation, call } => {
                self.raw_call_justification(invocation, call)
            }
            ConcreteSource::Effect { owner, effect } => self
                .annotations
                .comments_at_effect(owner, effect, &self.effect)
                .find(|comment| comment.has_justification())
                .map(SiteCommentAnnotation::id),
        }
    }
}

impl ConcreteEffect<'_> {
    pub fn sources(
        &self,
    ) -> impl Iterator<Item = EffectSeed<ConcreteSource, ConcreteEffectState>> + '_ {
        self.seeds.iter().cloned()
    }

    #[must_use]
    pub fn propagate(
        &self,
        state: &ConcreteEffectState,
        edge: PropagationEdge,
    ) -> Propagation<ConcreteEffectState> {
        if !self.const_boundary_policy.allows(edge, self.graph) {
            return Propagation::Ignore;
        }
        let mut next = state.clone();
        next.invocation_justification = None;
        next.current_function = match edge {
            PropagationEdge::Invocation(invocation) => {
                if state.current_function == state.source_owner
                    && state.invocation_guarantee.is_some_and(|guarantee| {
                        self.graph.invocation_guarantees(
                            invocation,
                            state.current_function,
                            guarantee,
                        )
                    })
                {
                    return Propagation::Ignore;
                }
                // A caller's protocol applies only to its own immediate payload,
                // never to a different future manually polled inside that payload.
                next.invocation_guarantee = None;
                next.provenance.cross_invocation(self.graph, invocation);
                if next
                    .provenance
                    .allows(self.graph, EvidenceContext::InvocationComment)
                {
                    next.invocation_justification =
                        self.invocation_justification(invocation, state.current_function);
                }
                self.graph.invocation(invocation).caller()
            }
            PropagationEdge::TransparentBody(edge) => self.graph.transparent_parent(edge),
            PropagationEdge::Handoff => unreachable!("handoff edges are not propagated"),
        };
        next.provenance.enter(
            self.graph,
            next.current_function,
            self.is_trusted_body(next.current_function),
        );
        Propagation::Follow(next)
    }

    pub fn terminate(
        &self,
        state: &ConcreteEffectState,
        site: TraceSite<'_, ConcreteSource>,
    ) -> Option<ConcreteTermination> {
        match site {
            TraceSite::Source(origin) => {
                if self.macro_ignored_sources.contains(origin) {
                    Some(ConcreteTermination::IgnoredBoundary)
                } else {
                    state
                        .provenance
                        .allows(self.graph, EvidenceContext::SourceComment)
                        .then(|| self.source_justification(*origin))
                        .flatten()
                        .map(ConcreteTermination::Justification)
                }
            }
            TraceSite::Function(function) => {
                if self.ignored_functions.contains(&function) {
                    Some(ConcreteTermination::IgnoredBoundary)
                } else {
                    None
                }
            }

            TraceSite::Invocation(invocation) => {
                if self.ignored_invocations.contains(&invocation) {
                    Some(ConcreteTermination::IgnoredBoundary)
                } else {
                    state
                        .invocation_justification
                        .map(ConcreteTermination::Justification)
                }
            }
        }
    }
}
