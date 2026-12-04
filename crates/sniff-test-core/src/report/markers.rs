//! Marker claim grouping and ambiguity projection.

use std::collections::{BTreeMap, BTreeSet};

use crate::artifact::CallId;
use crate::trace::{EffectTrace, FunctionId, TerminationSite, TraceNodeId};

use crate::annotations::{AnnotationId, AnnotationIndex};
use crate::artifact::CallFact;
use crate::artifact::{ArtifactFacts, EffectId, EffectKey, FunctionId as StableFunctionId};
use crate::compiler::invocations::InvocationGraph;
use crate::effects::EffectMetadata;
use crate::effects::concrete::ConcreteSource;
use crate::effects::obligation::{
    MarkerContext, ObligationTracker, TrackedEffect, TrackedOrigin, TrackedState,
    TrackedTermination,
};
use crate::effects::provenance::{EffectProvenance, EvidenceContext};
use crate::report_model::{InterpretedFinding, InterpretedFindingKind, InterpretedSites};

use super::{
    AuditedRoute, RouteAttribution, SiteRenderer, audited_path_from_root, display_path,
    effect_fact, path_from_root_until, set_effect_source,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SourceEffectGroup {
    Invocation(crate::trace::InvocationId, crate::artifact::CallId),
    /// One source call across concrete instantiations of its caller.
    SourceInvocation(
        crate::namespace::StableDefPathHash,
        crate::artifact::CallSiteId,
    ),
    Operation(StableFunctionId, crate::artifact::EffectGroupId),
    StandaloneOperation(StableFunctionId, EffectId),
    SourceOperation {
        definition: crate::namespace::StableDefPathHash,
        file: crate::artifact::SourceFileId,
        start: u64,
        end: u64,
        kind: crate::artifact::EffectKind,
        ordinal: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct MarkerEffectGroup {
    effect: EffectKey,
    source: SourceEffectGroup,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum MarkerWitness {
    Concrete {
        effect: EffectKey,
        origin: ConcreteSource,
        site: MarkerTraceSite,
    },
    Obligation {
        source: crate::trace::InvocationId,
        call: Option<CallId>,
        effect: EffectKey,
        invocation: crate::trace::InvocationId,
        context: MarkerContext,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum MarkerTraceSite {
    Source,
    Invocation {
        invocation: crate::trace::InvocationId,
        call: Option<CallId>,
        node: TraceNodeId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MarkerUse {
    annotation: AnnotationId,
    group: MarkerEffectGroup,
    witness: MarkerWitness,
}

pub(super) type MarkerClaims =
    BTreeMap<AnnotationId, BTreeMap<MarkerEffectGroup, Vec<MarkerWitness>>>;

struct MarkerProjection {
    function: StableFunctionId,
    function_path: String,
    route: AuditedRoute,
}

#[allow(clippy::too_many_arguments, reason = "report inputs remain explicit")]
pub(super) fn marker_ambiguities(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    concrete_effects: &BTreeMap<EffectKey, crate::effects::concrete::ConcreteEffect<'_>>,
    traces: &BTreeMap<EffectKey, EffectTrace>,
    tracked_effects: &BTreeMap<
        EffectKey,
        TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    >,
    claims: &MarkerClaims,
    metadata: &[EffectMetadata],
    root_function: FunctionId,
    renderer: &mut SiteRenderer<'_>,
) -> Vec<InterpretedFinding> {
    claims
        .iter()
        .filter_map(|(annotation, groups)| {
            if groups.is_empty() {
                return None;
            }
            let projections = groups
                .values()
                .filter_map(|witnesses| {
                    witnesses
                        .iter()
                        .cloned()
                        .filter_map(|witness| {
                            marker_projection(
                                artifact,
                                graph,
                                concrete_effects,
                                tracked_effects,
                                traces,
                                root_function,
                                witness,
                                renderer,
                            )
                        })
                        .min_by(marker_projection_order)
                })
                .collect::<Vec<_>>();
            if projections.is_empty() {
                return None;
            }
            let effect_count = projections.len();
            let comment = annotations.site_comment(*annotation)?;
            let justification_count = comment.justification_count();
            if justification_count == effect_count {
                return None;
            }
            let representative = projections.into_iter().min_by(marker_projection_order)?;
            Some(InterpretedFinding {
                effect: metadata
                    .iter()
                    .find(|metadata| metadata.key == *comment.effect())?
                    .clone(),
                kind: InterpretedFindingKind::AmbiguousMarker {
                    justification_count,
                    effect_count,
                },
                function: representative.function,
                function_path: representative.function_path,
                callee: None,
                source_range: comment.source_range().cloned(),
                contract_source_range: None,
                marker_evidence: None,
                sites: representative.route.sites,
                missing_requirements: Vec::new(),
                requirements: Vec::new(),
            })
        })
        .collect()
}

pub(super) fn collect_marker_claims(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    concrete_effects: &BTreeMap<EffectKey, crate::effects::concrete::ConcreteEffect<'_>>,
    traces: &BTreeMap<EffectKey, EffectTrace>,
    enabled_effects: &BTreeSet<EffectKey>,
) -> MarkerClaims {
    let mut uses = Vec::new();
    for (effect, trace) in traces {
        if !enabled_effects.contains(effect) {
            continue;
        }
        let Some(concrete) = concrete_effects.get(effect) else {
            continue;
        };
        for handled in trace.handled() {
            let (
                TrackedOrigin::Concrete(origin),
                TrackedTermination::Concrete(
                    crate::effects::concrete::ConcreteTermination::Justification(annotation),
                ),
            ) = (handled.origin(), handled.termination())
            else {
                continue;
            };
            let origin = *origin;
            let Some(site) = marker_trace_site(handled.site(), handled.node()) else {
                continue;
            };
            uses.extend(
                effect_groups(artifact, graph, concrete, effect, origin)
                    .into_iter()
                    .map(|group| MarkerUse {
                        annotation: *annotation,
                        group: MarkerEffectGroup {
                            effect: effect.clone(),
                            source: group,
                        },
                        witness: MarkerWitness::Concrete {
                            effect: effect.clone(),
                            origin,
                            site,
                        },
                    }),
            );
        }
    }
    for (effect, trace) in traces {
        if !enabled_effects.contains(effect) {
            continue;
        }
        for usage in &trace.obligation_markers {
            let source_invocation = usage.source_invocation();
            let groups = obligation_effect_groups(
                graph,
                concrete_effects.get(effect),
                effect,
                source_invocation,
                usage.source_calls(),
            );
            let witness = MarkerWitness::Obligation {
                source: source_invocation,
                call: usage.call,
                effect: effect.clone(),
                invocation: usage.invocation(),
                context: usage.context,
            };
            uses.extend(groups.into_iter().map(|source| MarkerUse {
                annotation: usage.annotation(),
                group: MarkerEffectGroup {
                    effect: effect.clone(),
                    source,
                },
                witness: witness.clone(),
            }));
        }
    }

    let mut claims = MarkerClaims::new();
    for usage in uses {
        claims
            .entry(usage.annotation)
            .or_default()
            .entry(usage.group)
            .or_default()
            .push(usage.witness);
    }
    for groups in claims.values_mut() {
        for witnesses in groups.values_mut() {
            witnesses.sort();
            witnesses.dedup();
        }
    }
    claims
}

fn marker_projection_order(
    left: &MarkerProjection,
    right: &MarkerProjection,
) -> std::cmp::Ordering {
    left.route
        .distance
        .cmp(&right.route.distance)
        .then_with(|| left.function_path.cmp(&right.function_path))
}

#[allow(
    clippy::too_many_arguments,
    reason = "marker audit joins effect and graph policy"
)]
fn marker_projection(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    concrete_effects: &BTreeMap<EffectKey, crate::effects::concrete::ConcreteEffect<'_>>,
    tracked_effects: &BTreeMap<
        EffectKey,
        TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    >,
    traces: &BTreeMap<EffectKey, EffectTrace>,
    root_function: FunctionId,
    witness: MarkerWitness,
    renderer: &mut SiteRenderer<'_>,
) -> Option<MarkerProjection> {
    let (function, mut route) = match &witness {
        MarkerWitness::Concrete {
            effect,
            origin,
            site,
        } => match site {
            MarkerTraceSite::Source => {
                let concrete = concrete_effects.get(effect)?;
                let endpoint = concrete_source_owner(graph, *origin)?;
                let route = audited_path_from_root(
                    artifact,
                    graph,
                    root_function,
                    endpoint,
                    |function, path: &EffectProvenance| concrete.is_opaque_on_path(function, path),
                    RouteAttribution::Definition(|function| concrete.is_trusted_function(function)),
                    |invocation| concrete.is_ignored_invocation(invocation),
                    renderer,
                )?;
                (graph.stable_function(endpoint), route)
            }
            MarkerTraceSite::Invocation {
                invocation,
                node,
                call,
            } => {
                let concrete = concrete_effects.get(effect)?;
                let effect_trace = traces.get(effect)?;
                marker_invocation_projection(
                    artifact,
                    graph,
                    effect_trace,
                    root_function,
                    *invocation,
                    MarkerContext::Node(*node),
                    *call,
                    renderer,
                    MarkerTraversalPolicy {
                        provenance: match effect_trace.node(*node)?.state() {
                            TrackedState::Concrete(state) => state.provenance().clone(),
                            TrackedState::Obligation(_) => return None,
                        },
                        is_opaque: |function, path: &EffectProvenance| {
                            concrete.is_opaque_on_path(function, path)
                        },
                        is_trusted_definition: |function| concrete.is_trusted_function(function),
                        is_ignored_invocation: |candidate| {
                            concrete.is_ignored_invocation(candidate)
                        },
                    },
                )?
            }
        },
        MarkerWitness::Obligation {
            source: _,
            call,
            effect,
            invocation,
            context,
        } => {
            let tracked = tracked_effects.get(effect)?;
            obligation_marker_projection(
                artifact,
                graph,
                tracked.obligations(),
                traces.get(effect)?,
                root_function,
                *invocation,
                *context,
                *call,
                effect,
                renderer,
            )?
        }
    };
    if let MarkerWitness::Concrete { effect, origin, .. } = witness
        && let Some(concrete) = concrete_effects.get(&effect)
    {
        set_concrete_source(
            artifact,
            graph,
            concrete,
            origin,
            &mut route.sites,
            renderer,
        );
    }
    Some(MarkerProjection {
        function,
        function_path: display_path(artifact, function),
        route,
    })
}

fn marker_trace_site(site: &TerminationSite, node: Option<TraceNodeId>) -> Option<MarkerTraceSite> {
    match site {
        TerminationSite::Source(_) => Some(MarkerTraceSite::Source),
        TerminationSite::Invocation { invocation, call } => Some(MarkerTraceSite::Invocation {
            call: *call,
            invocation: *invocation,
            node: node?,
        }),
        TerminationSite::Function(_) => None,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "marker projection inputs remain explicit"
)]
fn obligation_marker_projection(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    obligations: &ObligationTracker<'_>,
    trace: &EffectTrace,
    root_function: FunctionId,
    invocation: crate::trace::InvocationId,
    context: MarkerContext,
    call: Option<CallId>,
    effect: &EffectKey,
    renderer: &mut SiteRenderer<'_>,
) -> Option<(StableFunctionId, AuditedRoute)> {
    let provenance = match context {
        MarkerContext::OriginatingCall { .. } => {
            EffectProvenance::new(graph, graph.caller(invocation))
        }
        MarkerContext::Node(node) => trace.node(node)?.state().obligation()?.provenance().clone(),
    };
    marker_invocation_projection(
        artifact,
        graph,
        trace,
        root_function,
        invocation,
        context,
        call,
        renderer,
        MarkerTraversalPolicy {
            provenance,
            is_opaque: |function, path: &EffectProvenance| {
                obligations.trusts_function(effect, function)
                    && path.allows(graph, EvidenceContext::TrustedBoundary { function })
            },
            is_trusted_definition: |function| obligations.trusts_function(effect, function),
            is_ignored_invocation: |candidate| obligations.is_ignored_invocation(effect, candidate),
        },
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the marker and its source can be distinct invocations"
)]
fn marker_invocation_projection(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    effect_trace: &EffectTrace,
    root_function: FunctionId,
    invocation: crate::trace::InvocationId,
    context: MarkerContext,
    call: Option<CallId>,
    renderer: &mut SiteRenderer<'_>,
    policy: MarkerTraversalPolicy<
        impl Fn(FunctionId, &EffectProvenance) -> bool,
        impl Fn(crate::trace::InvocationId) -> bool,
        impl Fn(FunctionId) -> bool,
    >,
) -> Option<(StableFunctionId, AuditedRoute)> {
    let function = graph.invocation(invocation).caller();
    let mut provenance = policy.provenance;
    let (target, sites) = match context {
        MarkerContext::OriginatingCall { target, root } => {
            if root != root_function {
                return None;
            }
            (target, Default::default())
        }
        MarkerContext::Node(node) => {
            let trace_node = effect_trace.node(node)?;
            provenance.enter_caller(
                graph,
                function,
                invocation,
                (policy.is_trusted_definition)(function),
            );
            (trace_node.function(), trace_node.sites)
        }
    };
    let mut route = path_from_root_until(
        artifact,
        graph,
        root_function,
        function,
        provenance,
        policy.is_opaque,
        RouteAttribution::Definition(policy.is_trusted_definition),
        policy.is_ignored_invocation,
        renderer,
    )?;
    let edge = graph.invocation(invocation).edge();
    debug_assert!(call.is_none_or(|id| id == edge.id));
    let caller = graph.stable_function(function);
    renderer.set_call_source(artifact, caller, edge, &mut route.sites);
    route.distance += edge.macro_expansions.len() + 1;
    if let Some(source) = route.sites.source.as_mut() {
        let source = std::sync::Arc::make_mut(source);
        source.target = Some(graph.stable_function(target));
        source.target_path = Some(display_path(artifact, graph.stable_function(target)));
    }
    let propagated = renderer.project(artifact, graph, sites);
    route.sites.containment = route.sites.containment.or(propagated.containment);
    route.sites.source = propagated.source.or(route.sites.source);
    Some((caller, route))
}

struct MarkerTraversalPolicy<Opaque, Ignored, Trusted> {
    is_trusted_definition: Trusted,
    provenance: EffectProvenance,
    is_opaque: Opaque,
    is_ignored_invocation: Ignored,
}

fn effect_groups(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    concrete: &crate::effects::concrete::ConcreteEffect<'_>,
    effect_key: &EffectKey,
    origin: ConcreteSource,
) -> Vec<SourceEffectGroup> {
    match origin {
        ConcreteSource::Invocation { invocation } => {
            let owner = graph.stable_function(graph.invocation(invocation).caller());
            let group = concrete
                .invocation_source(invocation)
                .and_then(|source| {
                    source
                        .invocation_effects
                        .iter()
                        .find(|fact| &fact.effect == effect_key)
                        .and_then(|fact| fact.effect_group)
                })
                .map_or_else(
                    || invocation_group(graph, invocation, graph.invocation(invocation).edge().id),
                    |group| {
                        SourceEffectGroup::Operation(
                            StableFunctionId::generic(owner.def_path_hash),
                            group,
                        )
                    },
                );
            vec![group]
        }
        ConcreteSource::Effect { owner, effect } => vec![
            effect_fact(artifact, owner, effect)
                .and_then(|(_, fact)| fact.effect_group)
                .map_or(
                    standalone_operation_group(artifact, owner, effect),
                    |group| {
                        SourceEffectGroup::Operation(
                            StableFunctionId::generic(owner.def_path_hash),
                            group,
                        )
                    },
                ),
        ],
    }
}

pub(super) fn obligation_effect_groups(
    graph: &InvocationGraph,
    concrete: Option<&crate::effects::concrete::ConcreteEffect<'_>>,
    effect_key: &EffectKey,
    invocation: crate::trace::InvocationId,
    calls: impl IntoIterator<Item = crate::artifact::CallId>,
) -> Vec<SourceEffectGroup> {
    let owner = graph.stable_function(graph.invocation(invocation).caller());
    calls
        .into_iter()
        .filter_map(|call| Some(graph.invocation(invocation).edge()).filter(|edge| edge.id == call))
        .map(|edge| {
            let is_concrete =
                concrete.is_some_and(|concrete| concrete.invocation_source(invocation).is_some());
            if !is_concrete {
                return invocation_group(graph, invocation, edge.id);
            }
            edge.invocation_effects
                .iter()
                .find(|fact| &fact.effect == effect_key)
                .and_then(|fact| fact.effect_group)
                .map_or(invocation_group(graph, invocation, edge.id), |group| {
                    SourceEffectGroup::Operation(
                        StableFunctionId::generic(owner.def_path_hash),
                        group,
                    )
                })
        })
        .collect()
}

fn standalone_operation_group(
    artifact: &ArtifactFacts,
    owner: StableFunctionId,
    effect: EffectId,
) -> SourceEffectGroup {
    let Some((body, fact)) = effect_fact(artifact, owner, effect) else {
        return SourceEffectGroup::StandaloneOperation(owner, effect);
    };
    let Some(range) = &fact.source_range else {
        return SourceEffectGroup::StandaloneOperation(owner, effect);
    };
    // Raw effect IDs are local to each body and may shift between instances.
    // Keep distinct operations sharing a span, while merging their replicas.
    let ordinal = body
        .effects
        .iter()
        .take_while(|candidate| candidate.id != effect)
        .filter(|candidate| {
            candidate.effect == fact.effect
                && candidate.kind == fact.kind
                && candidate.source_range == fact.source_range
        })
        .count();
    SourceEffectGroup::SourceOperation {
        definition: owner.def_path_hash,
        file: range.file.clone(),
        start: range.byte_start,
        end: range.byte_end,
        kind: fact.kind.clone(),
        ordinal,
    }
}

fn invocation_group(
    graph: &InvocationGraph,
    invocation: crate::trace::InvocationId,
    call: crate::artifact::CallId,
) -> SourceEffectGroup {
    let owner = graph.stable_function(graph.invocation(invocation).caller());
    Some(graph.invocation(invocation).edge())
        .filter(|edge| edge.id == call)
        .filter(|edge| edge.source_range.is_some())
        .map_or(SourceEffectGroup::Invocation(invocation, call), |edge| {
            SourceEffectGroup::SourceInvocation(owner.def_path_hash, edge.call_site)
        })
}

fn concrete_source_owner(graph: &InvocationGraph, origin: ConcreteSource) -> Option<FunctionId> {
    match origin {
        ConcreteSource::Invocation { invocation, .. } => {
            Some(graph.invocation(invocation).caller())
        }
        ConcreteSource::Effect { owner, .. } => graph.function(owner),
    }
}

fn set_concrete_source(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    concrete: &crate::effects::concrete::ConcreteEffect<'_>,
    origin: ConcreteSource,
    sites: &mut InterpretedSites,
    renderer: &SiteRenderer<'_>,
) {
    match origin {
        ConcreteSource::Invocation { invocation } => {
            if let Some(source) = concrete.invocation_source(invocation) {
                set_invocation_source(artifact, graph, invocation, source, sites, renderer);
            }
        }
        ConcreteSource::Effect { owner, effect } => {
            if let Some((body, fact)) = effect_fact(artifact, owner, effect) {
                set_effect_source(body, fact, sites);
            }
        }
    }
}

fn set_invocation_source(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    invocation: crate::trace::InvocationId,
    source: &CallFact,
    sites: &mut InterpretedSites,
    renderer: &SiteRenderer<'_>,
) {
    renderer.set_call_source(
        artifact,
        graph.stable_function(graph.invocation(invocation).caller()),
        source,
        sites,
    );
    if let Some((step, target)) = sites.source.as_mut().zip(source.target.function_target()) {
        let step = std::sync::Arc::make_mut(step);
        step.target = Some(target.function);
        step.target_path = Some(target.display_path.clone());
    }
}
