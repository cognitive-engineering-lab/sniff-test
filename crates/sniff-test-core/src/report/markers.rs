//! Marker claim grouping and ambiguity projection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::artifact::CallId;
use crate::trace::{EffectTrace, FunctionId, TerminationSite, TraceNodeId};

use crate::annotations::{AnnotationId, AnnotationIndex};
use crate::artifact::CallFact;
use crate::artifact::{
    ArtifactFacts, EffectId, EffectKey, EffectKind, FunctionId as StableFunctionId, SourceRangeFact,
};
use crate::compiler::invocations::InvocationGraph;
use crate::effects::EffectMetadata;
use crate::effects::concrete::ConcreteSource;
use crate::effects::obligation::{MarkerContext, TrackedEffect, TrackedOrigin, TrackedTermination};
use crate::effects::provenance::EffectProvenance;
use crate::report_model::{
    InterpretedCallee, InterpretedFinding, InterpretedFindingKind, InterpretedSites,
    MarkerEffectSite,
};

use super::{
    AuditedRoute, RouteAttribution, SiteRenderer, audited_path_from_root, display_path,
    effect_fact, path_from_root_until, set_call_source, set_effect_source,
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
    evidence: MarkerEffectSite,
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
    renderer: &mut SiteRenderer,
) -> Vec<InterpretedFinding> {
    claims
        .iter()
        .filter_map(|(annotation, groups)| {
            if groups.is_empty() {
                return None;
            }
            let mut projections = groups
                .iter()
                .filter(|(group, _)| metadata.iter().any(|effect| effect.key == group.effect))
                .filter_map(|(_, witnesses)| {
                    witnesses
                        .iter()
                        .cloned()
                        .filter_map(|witness| {
                            marker_projection(
                                artifact,
                                graph,
                                annotations,
                                concrete_effects,
                                tracked_effects,
                                traces,
                                root_function,
                                witness,
                                renderer,
                            )
                        })
                        .min_by(|a, b| {
                            marker_projection_order(a, b).then_with(|| {
                                b.evidence
                                    .callee_contract
                                    .is_some()
                                    .cmp(&a.evidence.callee_contract.is_some())
                            })
                        })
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
            let representative = projections
                .iter()
                .min_by(|a, b| marker_projection_order(a, b))?;
            let function = representative.function;
            let function_path = representative.function_path.clone();
            let sites = representative.route.sites.clone();
            distinguish_shared_call_sites(&mut projections);
            projections.sort_by_key(|p| {
                p.evidence
                    .source_range
                    .as_ref()
                    .map(|r| (r.file.clone(), r.byte_start, r.byte_end))
            });
            let effects = projections.into_iter().map(|p| p.evidence).collect();
            Some(InterpretedFinding {
                effect: metadata
                    .iter()
                    .find(|metadata| metadata.key == *comment.effect())?
                    .clone(),
                kind: InterpretedFindingKind::AmbiguousMarker {
                    justification_count,
                    effects,
                },
                function,
                function_path,
                callee: None,
                source_range: comment.source_range().cloned(),
                contract_source_range: None,
                marker_evidence: None,
                sites,
                missing_requirements: Vec::new(),
                requirements: Vec::new(),
                trace_id: None,
                paths: Vec::new(),
            })
        })
        .collect()
}

/// Distinct effects inside a macro can share its outer invocation span.
fn distinguish_shared_call_sites(projections: &mut [MarkerProjection]) {
    let mut expansions = HashMap::<_, HashSet<_>>::new();
    for projection in projections.iter() {
        if let Some(range) = &projection.evidence.source_range
            && let Some(expanded) = projection
                .route
                .sites
                .source
                .as_ref()
                .and_then(|site| site.source_range.clone())
        {
            expansions
                .entry(range.clone())
                .or_default()
                .insert(expanded);
        }
    }
    for projection in projections {
        let evidence = &mut projection.evidence;
        if evidence
            .source_range
            .as_ref()
            .and_then(|range| expansions.get(range))
            .is_some_and(|ranges| ranges.len() > 1)
            && let Some(site) = &projection.route.sites.source
            && let Some(expanded) = &site.source_range
        {
            evidence.source_range = Some(expanded.clone());
        }
    }
}

pub(super) fn collect_marker_claims(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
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
            let (TrackedOrigin::Concrete(origin), TrackedTermination::Justification(annotation)) =
                (handled.origin(), handled.termination())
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
    // A root sees either zero groups or the one group justified by this comment.
    claims.retain(|annotation, groups| {
        groups.len() != 1
            || annotations
                .site_comment(*annotation)
                .is_none_or(|comment| comment.justification_count() != 1)
    });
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
    annotations: &AnnotationIndex,
    concrete_effects: &BTreeMap<EffectKey, crate::effects::concrete::ConcreteEffect<'_>>,
    tracked_effects: &BTreeMap<
        EffectKey,
        TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    >,
    traces: &BTreeMap<EffectKey, EffectTrace>,
    root_function: FunctionId,
    witness: MarkerWitness,
    renderer: &mut SiteRenderer,
) -> Option<MarkerProjection> {
    let (function, mut route) = marker_route(
        artifact,
        graph,
        tracked_effects,
        traces,
        root_function,
        &witness,
        renderer,
    )?;
    let (effect, operation, origin_range, contract) = match witness {
        MarkerWitness::Concrete { effect, origin, .. } => {
            let (range, operation) = concrete_effects
                .get(&effect)
                .and_then(|concrete| {
                    set_concrete_source(
                        artifact,
                        graph,
                        concrete,
                        &effect,
                        origin,
                        &mut route.sites,
                    )
                })
                .unwrap_or_default();
            (effect, operation, range, None)
        }
        MarkerWitness::Obligation {
            effect, context, ..
        } => {
            let contract = match context {
                MarkerContext::OriginatingCall { target } => {
                    annotations.effective_contract(graph, target, &effect)
                }
                MarkerContext::Node(node) => traces
                    .get(&effect)
                    .and_then(|trace| trace.node(node))
                    .and_then(|node| node.state().contract())
                    .and_then(|id| annotations.contract(id.annotation())),
            };
            (effect, None, None, contract)
        }
    };
    let site = route.sites.source.as_deref();
    let description = site
        .and_then(|site| site.target_path.clone())
        .unwrap_or_else(|| display_path(artifact, function));
    let evidence = MarkerEffectSite {
        effect,
        operation,
        source_range: origin_range.or_else(|| site.and_then(|site| site.source_range.clone())),
        description,
        callee_contract: contract.map(|contract| {
            let target = site
                .and_then(|site| site.target)
                .unwrap_or(contract.owner());
            InterpretedCallee {
                function: Some(target),
                path: display_path(artifact, target),
            }
        }),
        contract_source_range: contract.and_then(|contract| contract.source_range().cloned()),
    };
    Some(MarkerProjection {
        evidence,
        function,
        function_path: display_path(artifact, function),
        route,
    })
}

fn marker_route(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    tracked_effects: &BTreeMap<
        EffectKey,
        TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    >,
    traces: &BTreeMap<EffectKey, EffectTrace>,
    root_function: FunctionId,
    witness: &MarkerWitness,
    renderer: &mut SiteRenderer,
) -> Option<(StableFunctionId, AuditedRoute)> {
    Some(match witness {
        MarkerWitness::Concrete {
            effect,
            origin,
            site,
        } => match site {
            MarkerTraceSite::Source => {
                let policy = tracked_effects.get(effect)?.boundaries();
                let endpoint = concrete_source_owner(graph, *origin)?;
                let route = audited_path_from_root(
                    artifact,
                    graph,
                    root_function,
                    endpoint,
                    |function, path: &EffectProvenance| {
                        policy.is_opaque_on_path(graph, function, path)
                    },
                    &RouteAttribution::Definition(|function| policy.is_trusted_function(function)),
                    |invocation| policy.is_ignored_invocation(invocation),
                    renderer,
                )?;
                (graph.stable_function(endpoint), route)
            }
            MarkerTraceSite::Invocation {
                invocation,
                node,
                call,
            } => {
                let policy = tracked_effects.get(effect)?.boundaries();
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
                        provenance: effect_trace.node(*node)?.state().provenance().clone(),
                        is_opaque: |function, path: &EffectProvenance| {
                            policy.is_opaque_on_path(graph, function, path)
                        },
                        is_trusted_definition: |function| policy.is_trusted_function(function),
                        is_ignored_invocation: |candidate| policy.is_ignored_invocation(candidate),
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
                tracked.boundaries(),
                traces.get(effect)?,
                root_function,
                *invocation,
                *context,
                *call,
                renderer,
            )?
        }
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
    policy: &super::EffectBoundaries,
    trace: &EffectTrace,
    root_function: FunctionId,
    invocation: crate::trace::InvocationId,
    context: MarkerContext,
    call: Option<CallId>,
    renderer: &mut SiteRenderer,
) -> Option<(StableFunctionId, AuditedRoute)> {
    let provenance = match context {
        MarkerContext::OriginatingCall { .. } => {
            EffectProvenance::new(graph, graph.caller(invocation))
        }
        MarkerContext::Node(node) => trace.node(node)?.state().provenance().clone(),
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
                policy.is_trusted_on_path(graph, function, path)
            },
            is_trusted_definition: |function| policy.is_trusted_function(function),
            is_ignored_invocation: |candidate| policy.is_ignored_invocation(candidate),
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
    renderer: &mut SiteRenderer,
    policy: MarkerTraversalPolicy<
        impl Fn(FunctionId, &EffectProvenance) -> bool,
        impl Fn(crate::trace::InvocationId) -> bool,
        impl Fn(FunctionId) -> bool,
    >,
) -> Option<(StableFunctionId, AuditedRoute)> {
    let function = graph.invocation(invocation).caller();
    let mut provenance = policy.provenance;
    let (target, sites) = match context {
        MarkerContext::OriginatingCall { target } => {
            (target, crate::trace::PropagationSites::default())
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
        &RouteAttribution::Definition(policy.is_trusted_definition),
        policy.is_ignored_invocation,
        renderer,
    )?;
    let edge = graph.invocation(invocation).edge();
    debug_assert!(call.is_none_or(|id| id == edge.id));
    let caller = graph.stable_function(function);
    set_call_source(artifact, caller, edge, &mut route.sites);
    route.distance += edge.macro_expansions.len() + 1;
    if let Some(source) = route.sites.source.as_mut() {
        let source = std::sync::Arc::make_mut(source);
        source.target = Some(graph.stable_function(target));
        source.target_path = Some(display_path(artifact, graph.stable_function(target)));
    }
    let propagated = renderer.project(artifact, graph, sites);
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

/// Set the trace endpoint and return the origin range used by ordinary findings.
fn set_concrete_source(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    concrete: &crate::effects::concrete::ConcreteEffect<'_>,
    effect_key: &EffectKey,
    origin: ConcreteSource,
    sites: &mut InterpretedSites,
) -> Option<(Option<SourceRangeFact>, Option<EffectKind>)> {
    match origin {
        ConcreteSource::Invocation { invocation } => {
            let source = concrete.invocation_source(invocation)?;
            set_invocation_source(artifact, graph, invocation, source, sites);
            let operation = source
                .invocation_effects
                .iter()
                .find(|fact| &fact.effect == effect_key)
                .map(|fact| fact.kind.clone());
            Some((source.source_range.clone(), operation))
        }
        ConcreteSource::Effect { owner, effect } => {
            let (body, fact) = effect_fact(artifact, owner, effect)?;
            set_effect_source(body, fact, sites);
            Some((fact.source_range.clone(), Some(fact.kind.clone())))
        }
    }
}

fn set_invocation_source(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    invocation: crate::trace::InvocationId,
    source: &CallFact,
    sites: &mut InterpretedSites,
) {
    set_call_source(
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
