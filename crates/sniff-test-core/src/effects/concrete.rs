//! Shared tracking for compiler-discovered concrete effect seeds.

use std::collections::BTreeSet;

use crate::trace::{EffectSeed, FunctionId, InvocationId};

use super::boundaries::EffectBoundaries;
use super::source_filter::{EffectSourceFilter, SourceFilterContext};
use crate::annotations::{AnnotationIndex, AnnotationTarget};
use crate::artifact::{
    ArtifactFacts, CallFact, EffectFact, EffectId, EffectKey, FunctionId as StableFunctionId,
    MacroExpansionFact, same_macro_provenance,
};
use crate::compiler::invocations::InvocationGraph;
use crate::path_patterns::PathPatterns;

use super::obligation::{ObligationTracker, TrackedState};
use super::provenance::EvidenceContext;
use super::{Effect, ProbeError};
#[cfg(test)]
use crate::artifact::DefinitionNamespaceIndex;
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

/// Resolves preliminary sources through shared function, macro, and boundary
/// policy before constructing a domain's concrete effect tracker.
struct ConcreteSeedCollector<'a, 'policy> {
    graph: &'a InvocationGraph,
    ignored_macro_paths: &'policy PathPatterns,
    seeds: Vec<ConcreteEffectSeed>,
    macro_ignored_sources: BTreeSet<ConcreteSource>,
    invocation_sources: BTreeSet<InvocationId>,
}

impl<'a, 'policy> ConcreteSeedCollector<'a, 'policy> {
    fn new(graph: &'a InvocationGraph, config: &'policy EffectConfig) -> Self {
        Self {
            graph,
            ignored_macro_paths: config.ignored_namespaces(),
            seeds: Vec::new(),
            macro_ignored_sources: BTreeSet::new(),
            invocation_sources: BTreeSet::new(),
        }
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

    fn push_invocation(&mut self, invocation: InvocationId) {
        let site = self.graph.invocation(invocation);
        self.push_source(
            ConcreteSource::Invocation { invocation },
            site.caller(),
            &site.edge().macro_expansions,
        );
        self.invocation_sources.insert(invocation);
    }

    fn push_source(
        &mut self,
        source: ConcreteSource,
        owner: FunctionId,
        macro_expansions: &[MacroExpansionFact],
    ) {
        if macro_expansions.iter().any(|frame| {
            self.ignored_macro_paths
                .best_match(&frame.display_path)
                .is_some()
        }) {
            self.macro_ignored_sources.insert(source);
        }
        self.seeds.push(ConcreteEffectSeed::new(source, owner));
    }

    fn finish(self, annotations: &'a AnnotationIndex, effect: EffectKey) -> ConcreteEffect<'a> {
        ConcreteEffect::new(
            annotations,
            self.graph,
            effect,
            self.seeds,
            self.macro_ignored_sources,
            self.invocation_sources,
        )
    }
}

/// Discovers concrete sources for any effect using one framework-owned walk.
#[cfg(test)]
pub fn probe_concrete_effect<'annotations>(
    artifact: &ArtifactFacts,
    graph: &'annotations InvocationGraph,
    annotations: &'annotations AnnotationIndex,
    namespaces: &DefinitionNamespaceIndex,
    domain: &dyn Effect,
) -> Result<(ConcreteEffect<'annotations>, EffectBoundaries), ProbeError> {
    let boundaries = EffectBoundaries::resolve(artifact, graph, namespaces, domain.config());
    let sources =
        probe_concrete_effect_with_filter(artifact, graph, annotations, &boundaries, domain, None)?;
    Ok((sources, boundaries))
}

pub fn probe_concrete_effect_with_filter<'annotations>(
    artifact: &ArtifactFacts,
    graph: &'annotations InvocationGraph,
    annotations: &'annotations AnnotationIndex,
    boundaries: &EffectBoundaries,
    domain: &dyn Effect,
    source_filter: Option<(&EffectSourceFilter<'_>, &SourceFilterContext<'_>)>,
) -> Result<ConcreteEffect<'annotations>, ProbeError> {
    let mut seeds = ConcreteSeedCollector::new(graph, domain.config());
    for body in graph.included_body_facts(artifact) {
        let owner = graph.function(body.function).ok_or_else(|| {
            ProbeError::new(format!(
                "{} source owner {:?} is missing from the invocation graph",
                domain.key().as_str(),
                body.function
            ))
        })?;
        if boundaries.is_ignored_function(owner) {
            continue;
        }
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
                seeds.push_invocation(invocation);
            }
        }
    }
    Ok(seeds.finish(annotations, domain.key().clone()))
}

#[cfg(test)]
pub fn probe_concrete_effect_for<'annotations, E: super::EffectSpec>(
    artifact: &ArtifactFacts,
    graph: &'annotations InvocationGraph,
    annotations: &'annotations AnnotationIndex,
    namespaces: &DefinitionNamespaceIndex,
    config: &EffectConfig,
) -> Result<(ConcreteEffect<'annotations>, EffectBoundaries), ProbeError> {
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

pub use crate::trace::TrackedTermination as ConcreteTermination;

/// Compiler-discovered operation seeds for one effect.
pub struct ConcreteEffect<'annotations> {
    annotations: &'annotations AnnotationIndex,
    graph: &'annotations InvocationGraph,
    effect: EffectKey,
    seeds: Vec<EffectSeed<ConcreteSource, TrackedState>>,

    macro_ignored_sources: BTreeSet<ConcreteSource>,
    invocation_sources: BTreeSet<InvocationId>,
}

impl<'annotations> ConcreteEffect<'annotations> {
    #[must_use]
    pub fn new(
        annotations: &'annotations AnnotationIndex,
        graph: &'annotations InvocationGraph,
        effect: EffectKey,
        seeds: Vec<ConcreteEffectSeed>,
        macro_ignored_sources: BTreeSet<ConcreteSource>,
        invocation_sources: BTreeSet<InvocationId>,
    ) -> Self {
        let seeds = seeds
            .into_iter()
            .map(|seed| {
                let state = TrackedState::operation(
                    graph,
                    effect.clone(),
                    seed.owner,
                    seed.invocation_guarantee,
                );
                EffectSeed::new(seed.source, seed.owner, state)
            })
            .collect();
        Self {
            annotations,
            graph,
            effect,
            seeds,
            macro_ignored_sources,
            invocation_sources,
        }
    }

    #[must_use]
    #[cfg(test)]
    pub fn source_count(&self) -> usize {
        self.seeds.len()
    }

    #[must_use]
    pub fn invocation_source(&self, invocation: InvocationId) -> Option<&CallFact> {
        self.invocation_sources
            .contains(&invocation)
            .then(|| self.graph.invocation(invocation).edge())
    }

    pub fn sources(&self) -> impl Iterator<Item = EffectSeed<ConcreteSource, TrackedState>> + '_ {
        self.seeds.iter().cloned()
    }

    pub(crate) fn source_termination(
        &self,
        tracker: &ObligationTracker<'_>,
        state: &mut TrackedState,
        origin: ConcreteSource,
    ) -> Option<ConcreteTermination> {
        if self.macro_ignored_sources.contains(&origin) {
            return Some(ConcreteTermination::IgnoredBoundary);
        }
        if state
            .provenance()
            .allows(self.graph, EvidenceContext::SourceComment)
        {
            let target = match origin {
                ConcreteSource::Invocation { invocation } => AnnotationTarget::Invocation {
                    invocation,
                    call: self.graph.invocation(invocation).edge().id,
                },
                ConcreteSource::Effect { owner, effect } => {
                    AnnotationTarget::Effect { owner, effect }
                }
            };
            tracker.apply_comments(
                state,
                self.annotations.comments_at_target(&target, &self.effect),
            );
        }
        state.termination()
    }
}
