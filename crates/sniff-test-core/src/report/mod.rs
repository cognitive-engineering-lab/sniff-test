//! Projection of compiler facts and effect traces into policy-neutral findings.
//!
//! It probes concrete effects, traces them through the shared core worklists,
//! and projects trace outcomes for configured report roots. A narrow,
//! effect-provided boundary-aware path lookup associates ambiguous annotations
//! with audited roots; effect propagation itself is exclusively performed by
//! the shared engine.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::sync::Arc;

use rustc_data_structures::fx::{FxHashMap, FxHasher};

use crate::trace::{
    ContainmentCheck, EffectTrace, FunctionId, PropagationEdge, RootRoutes, TerminationSite,
    TraceEdge, TraceNodeId, TraceOptions,
};

use crate::annotations::{AnnotationIndex, AnnotationWorkspaceIndex};
use crate::artifact::{
    AnnotationFactKind, AnnotationProbingFact, AnnotationRole, AnnotationTargetFact, ArtifactFacts,
    CallTargetFact, DefinitionNamespaceIndex, EffectFact, EffectId, EffectKey, FunctionFact,
    FunctionId as StableFunctionId, FunctionTargetFact, MarkerEvidenceState,
    UnverifiedMarkerProbeReason,
};
use crate::compiler::invocations::{
    FunctionLookup, InvocationGraph, InvocationResolution, UnresolvedCallTargetReason,
};
use crate::config::EffectConfig;
use crate::config::{MarkerProbing, SniffTestConfig};
use crate::contracts::normalize_requirement_name;
use crate::effects::InvocationSourceBranch;
use crate::effects::concrete::{ConcreteSource, probe_concrete_effect_with_filter};
use crate::effects::obligation::{
    ObligationEffectPolicy, ObligationTracker, TrackedEffect, TrackedOrigin, TrackedState,
    TrackedTermination,
};
use crate::effects::source_filter::{EffectSourceFilter, SourceFilterContext};
use crate::effects::visit::EffectPassRegistry;
use crate::effects::{Effect, EffectMetadata};
#[cfg(test)]
use crate::effects::{EffectSelection, EffectSpec, selected_effect_objects};

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ReportEffect {
    Panic,
    Safety,
}

#[cfg(test)]
impl ReportEffect {
    fn key(self) -> EffectKey {
        match self {
            Self::Panic => EffectKey::new(Panic::EFFECT_NAME),
            Self::Safety => EffectKey::new(Safety::EFFECT_NAME),
        }
    }
}
#[cfg(test)]
use crate::effects::panic::Panic;
use crate::effects::provenance::{EffectProvenance, EvidenceContext};
#[cfg(test)]
use crate::effects::safety::Safety;
use crate::report_model::{
    DomainCompleteness, EffectCompleteness, IncompleteReason, InterpretationRoot,
    InterpretedCallee, InterpretedFinding, InterpretedFindingKind, InterpretedTrace,
    InterpretedTraceStep, InterpretedTraceStepKind, RootInterpretation, TraceFrontier,
    UnresolvedCallCoverage, UnresolvedCallMechanism, UnresolvedCallSite,
};
use crate::source_overrides::ResolvedSourceOverrides;
use crate::workspace::ArtifactAnalysisGraph;

mod markers;
#[cfg(test)]
use markers::{SourceEffectGroup, obligation_effect_groups};
use markers::{collect_marker_claims, marker_ambiguities};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectReportError {
    message: String,
}

type ConcreteTrace = crate::trace::DomainTrace;

impl EffectReportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for EffectReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for EffectReportError {}

#[cfg(test)]
pub fn trace_workspace(
    local: &ArtifactFacts,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
    roots: &[InterpretationRoot],
    config: &SniffTestConfig,
) -> Result<Vec<RootInterpretation>, EffectReportError> {
    let effects = EffectSelection::default();
    let selected_effects = selected_effect_objects(&effects, config);
    let cli_effects = selected_effects
        .iter()
        .map(|effect| effect.key().clone())
        .collect();
    trace_selected_workspace(
        local,
        local_stable_crate_id,
        dependencies,
        &BTreeMap::new(),
        roots,
        config,
        &ResolvedSourceOverrides::default(),
        &selected_effects,
        &cli_effects,
        &BTreeMap::new(),
        &BTreeMap::new(),
        TraceProjection::Full,
        None,
    )
}

#[derive(Clone, Copy, Default)]
pub enum TraceProjection {
    #[default]
    Full,
    Compact,
    Replay(usize),
}

#[allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "the selected effect probes and traces stay visible in one production entry point"
)]
pub fn trace_selected_workspace(
    local: &ArtifactFacts,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
    rustc_dependencies: &BTreeMap<u64, BTreeSet<u64>>,
    roots: &[InterpretationRoot],
    config: &SniffTestConfig,
    source_overrides: &ResolvedSourceOverrides,
    effects: &[Box<dyn Effect + '_>],
    cli_effects: &BTreeSet<EffectKey>,
    item_effects: &BTreeMap<String, BTreeSet<EffectKey>>,
    crate_names: &BTreeMap<u64, String>,
    projection: TraceProjection,
    can_contain: Option<&ContainmentCheck<'_>>,
) -> Result<Vec<RootInterpretation>, EffectReportError> {
    let source_filter = EffectSourceFilter::from_config(&config.analysis);
    let source_context = SourceFilterContext {
        reporting_crate_id: local_stable_crate_id,
        crate_names,
    };
    let mut artifact = compose_workspace_artifact(local, dependencies)?;
    source_overrides
        .justifications
        .apply(&mut artifact)
        .map_err(|error| EffectReportError::new(error.to_string()))?;
    let artifact = &artifact;
    let mut crate_dependencies = dependencies
        .artifacts()
        .map(|artifact| {
            (
                artifact.artifact.id.stable_crate_id,
                artifact
                    .dependencies
                    .iter()
                    .map(|id| id.stable_crate_id)
                    .collect(),
            )
        })
        .collect::<BTreeMap<_, BTreeSet<_>>>();
    crate_dependencies.insert(
        local_stable_crate_id,
        dependencies
            .direct_dependency_ids()
            .map(|id| id.stable_crate_id)
            .collect(),
    );
    crate_dependencies.extend(
        rustc_dependencies
            .iter()
            .map(|(&owner, children)| (owner, children.clone())),
    );
    let namespaces = artifact.definition_namespace_index();
    let mut pass_registry = EffectPassRegistry::default();
    for effect in effects {
        effect.register_passes(&mut pass_registry);
    }
    let trace_options = TraceOptions {
        max_depth: config.analysis.max_trace_depth,
        state_budget: config.analysis.trace_state_budget,
    };
    let marker_probing = annotation_probing_fact(config.analysis.marker_probing);
    let function_lookup = Arc::new(FunctionLookup::new(artifact));
    let all_metadata = effects
        .iter()
        .map(|effect| effect.metadata().clone())
        .collect::<Vec<_>>();
    let annotation_index = AnnotationWorkspaceIndex::new(
        artifact,
        &namespaces,
        &config.contracts.overrides,
        &source_overrides.contracts,
        config.analysis.marker_probing,
        &all_metadata,
    );

    let mut trace_steps = TraceStepCache {
        can_contain,
        projection,
        ..Default::default()
    };
    roots
        .iter()
        .cloned()
        .map(|root| {
            trace_steps.next_witness = 0;
            let effects = effects
                .iter()
                .filter(|effect| {
                    cli_effects.contains(effect.key())
                        || item_effects
                            .get(&root.path)
                            .is_some_and(|items| items.contains(effect.key()))
                })
                .collect::<Vec<_>>();
            let selected_metadata = effects
                .iter()
                .map(|effect| effect.metadata().clone())
                .collect::<Vec<_>>();
            let mut graph = InvocationGraph::from_function_lookup_roots(
                artifact,
                &function_lookup,
                &[root.function],
            )
            .map_err(|error| EffectReportError::new(error.to_string()))?;
            graph.set_dependencies(&crate_dependencies);
            let root_functions = graph.function_aliases(root.function).collect::<Vec<_>>();
            if root_functions.is_empty() {
                return Err(EffectReportError::new(format!(
                    "report root `{}` is absent from the invocation graph",
                    root.path
                )));
            }
            let annotations = AnnotationIndex::from_workspace_index(
                artifact,
                &graph,
                &annotation_index,
                &selected_metadata,
            )
            .map_err(|error| EffectReportError::new(error.to_string()))?;
            let concrete_effects = effects
                .iter()
                .map(|effect| {
                    let concrete = probe_concrete_effect_with_filter(
                        artifact,
                        &graph,
                        &annotations,
                        &namespaces,
                        effect.as_ref(),
                        Some((&source_filter, &source_context)),
                    )
                    .map_err(|error| EffectReportError::new(error.to_string()))?;
                    Ok((effect.key().clone(), concrete))
                })
                .collect::<Result<BTreeMap<_, _>, EffectReportError>>()?;
            let obligation_policies = concrete_effects.iter().map(|(effect, concrete)| {
                ObligationEffectPolicy::new(
                    effect.clone(),
                    concrete.trusted_functions(),
                    concrete.ignored_invocations(),
                )
                .with_ignored_functions(concrete.ignored_functions())
                .with_const_boundary_policy(concrete.const_boundary_policy)
            });
            let obligations = ObligationTracker::probe_with_filter(
                &graph,
                &annotations,
                config.analysis.effect_doc_matching,
                obligation_policies,
                Some((&source_filter, &source_context)),
            );
            let tracked_effects = concrete_effects
                .iter()
                .map(|(effect, concrete)| {
                    (
                        effect.clone(),
                        TrackedEffect::new(concrete, &obligations, effect.clone()),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let routes = RootRoutes::new(&graph, &root_functions);
            let effect_traces = tracked_effects
                .iter()
                .map(|(effect, tracked)| {
                    (
                        effect.clone(),
                        crate::trace::trace_with_projection(
                            &graph,
                            tracked,
                            effect,
                            trace_options,
                            &routes,
                            if matches!(projection, TraceProjection::Full) {
                                None
                            } else {
                                can_contain
                            },
                        ),
                    )
                })
                .collect::<BTreeMap<_, ConcreteTrace>>();
            let active_nodes = effect_traces
                .iter()
                .map(|(effect, trace)| {
                    (
                        effect.clone(),
                        ActiveRootNodeIndex::new(trace, graph.function_count()),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            let ambiguity_effects = effects
                .iter()
                .filter(|effect| !effect.config().finding_lints().ambiguous_marker.is_allow())
                .map(|effect| effect.key().clone())
                .collect::<BTreeSet<_>>();
            let marker_claims = if ambiguity_effects.is_empty() {
                BTreeMap::new()
            } else {
                collect_marker_claims(
                    artifact,
                    &graph,
                    &concrete_effects,
                    &effect_traces,
                    &tracked_effects,
                    &ambiguity_effects,
                )
            };
            let mut findings = Vec::new();
            for root_function in root_functions.iter().copied() {
                let mut obligation_findings = Vec::new();
                for (effect, concrete) in &concrete_effects {
                    if let Some(trace) = effect_traces.get(effect) {
                        let metadata = selected_metadata
                            .iter()
                            .find(|metadata| &metadata.key == effect)
                            .expect("every probed effect has selected metadata");
                        let projected = active_node_findings(
                            artifact,
                            &graph,
                            &annotations,
                            metadata,
                            &tracked_effects[effect],
                            trace,
                            root_function,
                            active_nodes[effect].nodes(root_function),
                            &root,
                            marker_probing,
                            &mut trace_steps,
                        );
                        findings.extend(projected.concrete);
                        obligation_findings.extend(projected.obligations);
                        findings.extend(justified_undocumented_invocation_findings(
                            artifact,
                            &graph,
                            &annotations,
                            metadata,
                            concrete,
                            trace,
                            root_function,
                            &mut trace_steps,
                        ));
                    }
                }
                for domain in &effects {
                    let effect = domain.key();
                    let concrete = concrete_effects
                        .get(effect)
                        .expect("selected effect was probed");
                    if domain
                        .config()
                        .effective_coverage()
                        .unresolved_call_target
                        .is_allow()
                    {
                        continue;
                    }
                    let metadata = selected_metadata
                        .iter()
                        .find(|metadata| &metadata.key == effect)
                        .expect("selected effect metadata");
                    findings.extend(unresolved_call_target_findings(
                        artifact,
                        &graph,
                        &annotations,
                        root_function,
                        metadata,
                        domain.config(),
                        &namespaces,
                        |function, path: &EffectProvenance| {
                            concrete.is_opaque_on_path(function, path)
                        },
                        |function| concrete.is_trusted_coverage_body(function),
                        |invocation| concrete.is_ignored_invocation(invocation),
                        &source_filter,
                        &source_context,
                        &mut trace_steps,
                    ));
                }
                if !marker_claims.is_empty() {
                    findings.extend(marker_ambiguities(
                        artifact,
                        &graph,
                        &annotations,
                        &concrete_effects,
                        &effect_traces,
                        &tracked_effects,
                        &marker_claims,
                        &selected_metadata,
                        root_function,
                        &mut trace_steps,
                    ));
                }
                findings.extend(obligation_findings);
            }
            // A source definition can have both generic and monomorphized graph
            // identities. They are deliberately traced independently, but they
            // still describe one source-level finding when their projected path
            // and state are identical.
            let unique = deduplicate_source_findings(findings);
            let completeness_by_effect = effects
                .iter()
                .map(|effect| {
                    let trace = effect_traces
                        .get(effect.key())
                        .expect("selected effect was traced");
                    let reasons = missing_body_reasons(
                        artifact,
                        &graph,
                        &namespaces,
                        dependencies,
                        local_stable_crate_id,
                        &root_functions,
                        pass_registry.requires_defining_body(effect.key()),
                        effect.config(),
                        &mut trace_steps,
                    );
                    (
                        effect.key().clone(),
                        completeness(
                            artifact,
                            trace,
                            &graph,
                            &root_functions,
                            trace_options,
                            AdditionalCompleteness { reasons },
                            &mut trace_steps,
                        ),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            Ok(RootInterpretation {
                root,
                findings: unique,
                completeness: EffectCompleteness {
                    effects: completeness_by_effect,
                },
            })
        })
        .collect()
}

fn path_from_root(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    root: FunctionId,
    target: FunctionId,
    detail: PathDetail<'_>,
) -> Option<InterpretedTrace> {
    let mut parents = FxHashMap::default();
    parents.insert(target, None);
    let mut queue = std::collections::VecDeque::from([target]);
    while let Some(function) = queue.pop_front() {
        if function == root {
            let mut cursor = root;
            let edges = std::iter::from_fn(|| {
                let (edge, child) = parents[&cursor]?;
                cursor = child;
                Some((edge, child))
            });
            return Some(project_path(artifact, graph, edges, detail));
        }
        for (edge, parent) in body_parents(graph, function) {
            if let std::collections::hash_map::Entry::Vacant(entry) = parents.entry(parent) {
                entry.insert(Some((edge, function)));
                queue.push_back(parent);
            }
        }
    }
    None
}

fn body_parents(
    graph: &InvocationGraph,
    function: FunctionId,
) -> impl Iterator<Item = (PropagationEdge, FunctionId)> + '_ {
    let incoming = graph
        .incoming_invocations(function)
        .iter()
        .map(|&invocation| {
            (
                PropagationEdge::Invocation(invocation),
                graph.caller(invocation),
            )
        });
    let transparent = graph.transparent_parents(function).iter().map(|&edge| {
        (
            PropagationEdge::TransparentBody(edge),
            graph.transparent_parent(edge),
        )
    });
    incoming.chain(transparent)
}

enum RouteAttribution<Trust> {
    Definition(Trust),
    Coverage(Trust),
}

impl<Trust: Fn(FunctionId) -> bool> RouteAttribution<Trust> {
    fn seed(&self, graph: &InvocationGraph, origin: FunctionId) -> EffectProvenance {
        match self {
            Self::Definition(_) => EffectProvenance::new(graph, origin),
            Self::Coverage(_) => EffectProvenance::for_coverage(graph, origin),
        }
    }

    fn enter_caller(
        &self,
        provenance: &mut EffectProvenance,
        graph: &InvocationGraph,
        function: FunctionId,
        edge: PropagationEdge,
    ) {
        match self {
            Self::Definition(trusted) => {
                provenance.enter_caller(graph, function, edge, trusted(function))
            }
            Self::Coverage(trusted) => {
                provenance.enter_coverage(graph, function, trusted(function))
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "route policy and witness projection are independent inputs"
)]
fn audited_path_from_root(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    root: FunctionId,
    target: FunctionId,
    is_opaque: impl Fn(FunctionId, &EffectProvenance) -> bool,
    attribution: RouteAttribution<impl Fn(FunctionId) -> bool>,
    is_ignored_invocation: impl Fn(crate::trace::InvocationId) -> bool,
    detail: PathDetail<'_>,
) -> Option<InterpretedTrace> {
    path_from_root_until(
        artifact,
        graph,
        root,
        target,
        attribution.seed(graph, target),
        is_opaque,
        attribution,
        is_ignored_invocation,
        detail,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "route policy and witness projection are independent inputs"
)]
fn path_from_root_until(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    root: FunctionId,
    target: FunctionId,
    provenance: EffectProvenance,
    is_opaque: impl Fn(FunctionId, &EffectProvenance) -> bool,
    attribution: RouteAttribution<impl Fn(FunctionId) -> bool>,
    is_ignored_invocation: impl Fn(crate::trace::InvocationId) -> bool,
    detail: PathDetail<'_>,
) -> Option<InterpretedTrace> {
    let mut links: Vec<(PropagationEdge, FunctionId, Option<usize>)> = Vec::new();
    let mut queue = std::collections::VecDeque::from([(target, None, provenance)]);
    let mut visited = BTreeSet::new();
    while let Some((function, link, provenance)) = queue.pop_front() {
        if !visited.insert((function, provenance.clone())) || is_opaque(function, &provenance) {
            continue;
        }
        if function == root {
            let mut cursor: Option<usize> = link;
            let edges = std::iter::from_fn(|| {
                let (edge, child, next) = links[cursor?];
                cursor = next;
                Some((edge, child))
            });
            return Some(project_path(artifact, graph, edges, detail));
        }
        for (edge, parent) in body_parents(graph, function) {
            let mut next = provenance.clone();
            if let PropagationEdge::Invocation(invocation) = edge {
                if is_ignored_invocation(invocation) {
                    continue;
                }
                next.cross_invocation(graph, invocation, function);
            }
            attribution.enter_caller(&mut next, graph, parent, edge);
            let next_link = links.len();
            links.push((edge, function, link));
            queue.push_back((parent, Some(next_link), next));
        }
    }
    None
}

fn project_path(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    edges: impl IntoIterator<Item = (PropagationEdge, FunctionId)>,
    detail: PathDetail<'_>,
) -> InterpretedTrace {
    let mut trace = InterpretedTrace {
        omitted_steps: 0,
        witness: None,
        steps: Vec::new(),
    };
    trace.witness = detail.ticket;
    let mut append = |(edge, child)| match edge {
        PropagationEdge::Invocation(invocation) => {
            if let Some(source) = graph.source_edge(invocation, child) {
                append_call_trace(
                    artifact,
                    graph.stable_function(graph.caller(invocation)),
                    source,
                    &mut trace,
                );
            }
        }
        PropagationEdge::TransparentBody(transparent) => {
            let parent = graph.transparent_parent(transparent);
            let source = graph.transparent_source(transparent);
            trace.steps.push(std::sync::Arc::new(InterpretedTraceStep {
                caller: graph.stable_function(parent),
                caller_path: display_path(artifact, graph.stable_function(parent)),
                call: source.id,
                marker_call: None,
                kind: InterpretedTraceStepKind::Reachability(source.kind),
                source_range: source.source_range.clone(),
                target: Some(graph.stable_function(child)),
                target_path: Some(display_path(artifact, graph.stable_function(child))),
            }));
        }
        PropagationEdge::Handoff => unreachable!("handoff edges are not graph paths"),
    };
    if let Some(can_contain) = detail.compact {
        let mut total = 0;
        let mut first = None;
        let mut containment = None;
        let mut last = None;
        for hop @ (edge, child) in edges {
            match edge {
                PropagationEdge::Invocation(invocation) => {
                    let Some(call) = graph.source_edge(invocation, child) else {
                        continue;
                    };
                    total += call.macro_expansions.len() + 1;
                    if containment.is_none()
                        && can_contain(graph.stable_function(graph.caller(invocation)), call.id)
                    {
                        containment = Some(hop);
                    }
                }
                PropagationEdge::TransparentBody(_) => total += 1,
                PropagationEdge::Handoff => unreachable!("handoffs end the path"),
            }
            first.get_or_insert(hop);
            last = Some(hop);
        }
        // Include the same hop only once, even for a single-step path.
        let mut previous = None;
        for hop in [first, containment, last].into_iter().flatten() {
            if Some(hop) != previous {
                append(hop);
                previous = Some(hop);
            }
        }
        trace.omitted_steps = total - trace.steps.len();
    } else {
        edges.into_iter().for_each(append);
    }
    trace
}

fn deduplicate_source_findings(findings: Vec<InterpretedFinding>) -> Vec<InterpretedFinding> {
    let hashes = BuildHasherDefault::<FxHasher>::default();
    deduplicate_source_findings_with(
        findings,
        |finding| hashes.hash_one(SourceFindingFingerprint(finding)),
        same_source_finding,
    )
}

fn deduplicate_source_findings_with(
    findings: Vec<InterpretedFinding>,
    mut fingerprint: impl FnMut(&InterpretedFinding) -> u64,
    mut matches: impl FnMut(&InterpretedFinding, &InterpretedFinding) -> bool,
) -> Vec<InterpretedFinding> {
    let mut unique = Vec::with_capacity(findings.len());
    let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
    for finding in findings {
        let candidates = buckets.entry(fingerprint(&finding)).or_default();
        if !candidates
            .iter()
            .any(|&index| matches(&unique[index], &finding))
        {
            candidates.push(unique.len());
            unique.push(finding);
        }
    }
    unique
}

/// Hash only unconditional equality fields from `same_source_finding`.
/// Instance/call matching is non-transitive, so fingerprints only select
/// candidates; the predicate and retained insertion order remain authoritative.
struct SourceFindingFingerprint<'a>(&'a InterpretedFinding);

impl Hash for SourceFindingFingerprint<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let finding = self.0;
        finding.effect.hash(state);
        finding.kind.hash(state);
        finding.function_path.hash(state);
        finding
            .callee
            .as_ref()
            .map(|callee| &callee.path)
            .hash(state);
        finding.source_range.hash(state);
        finding.marker_evidence.hash(state);
        finding.missing_requirements.hash(state);
        finding.requirements.hash(state);
        finding.trace.steps.len().hash(state);
        // Stable identities and source locations discriminate trace topology
        // without rehashing long rendered aliases at every step. The full
        // predicate below still compares aliases and resolves hash collisions.
        for step in &finding.trace.steps {
            step.caller.def_path_hash.hash(state);
            step.kind.hash(state);
            step.source_range.hash(state);
        }
    }
}

fn same_source_finding(left: &InterpretedFinding, right: &InterpretedFinding) -> bool {
    left.effect == right.effect
        && left.kind == right.kind
        && left.function_path == right.function_path
        && left.callee.as_ref().map(|callee| &callee.path)
            == right.callee.as_ref().map(|callee| &callee.path)
        && left.source_range == right.source_range
        && left.marker_evidence == right.marker_evidence
        && left.missing_requirements == right.missing_requirements
        && left.requirements == right.requirements
        && left.trace.steps.len() == right.trace.steps.len()
        && left
            .trace
            .steps
            .iter()
            .zip(&right.trace.steps)
            .all(|(left, right)| {
                Arc::ptr_eq(left, right)
                    || (left.caller.def_path_hash == right.caller.def_path_hash
                        && (left.caller != right.caller || left.call == right.call)
                        && left.caller_path == right.caller_path
                        && left.kind == right.kind
                        && left.source_range == right.source_range
                        && left.target_path == right.target_path)
            })
}

/// A context-independent body belongs to its defining artifact when available.
/// Exact consumer instances retain distinct context-qualified identities.
fn insert_context_body(
    functions: &mut BTreeMap<StableFunctionId, crate::artifact::FunctionFact>,
    body: &crate::artifact::FunctionFact,
) {
    use crate::artifact::FunctionFactProvenance;
    let defining = matches!(body.provenance, FunctionFactProvenance::DefiningArtifact);
    let keep_defining = body.function.instance_hash.is_none()
        && !defining
        && functions.get(&body.function).is_some_and(|existing| {
            matches!(
                existing.provenance,
                FunctionFactProvenance::DefiningArtifact
            )
        });
    if !keep_defining {
        functions.insert(body.function, body.clone());
    }
}

fn compose_workspace_artifact(
    local: &ArtifactFacts,
    dependencies: &ArtifactAnalysisGraph,
) -> Result<ArtifactFacts, EffectReportError> {
    let mut functions = std::collections::BTreeMap::new();
    let mut definitions = BTreeMap::new();
    let mut sources = std::collections::BTreeMap::new();
    for dependency in dependencies.artifacts() {
        for definition in &dependency.facts.definitions {
            definitions
                .entry(definition.definition)
                .or_insert_with(|| definition.clone());
        }
        for body in &dependency.facts.functions {
            insert_context_body(&mut functions, body);
        }
        for source in &dependency.facts.source_files {
            sources
                .entry(source.id.clone())
                .or_insert_with(|| source.clone());
        }
    }
    for definition in &local.definitions {
        definitions.insert(definition.definition, definition.clone());
    }
    for body in &local.functions {
        insert_context_body(&mut functions, body);
    }
    for source in &local.source_files {
        sources.insert(source.id.clone(), source.clone());
    }
    ArtifactFacts::with_definitions(
        functions.into_values().collect(),
        sources.into_values().collect(),
        definitions.into_values().collect(),
    )
    .map_err(|error| EffectReportError::new(format!("invalid linked workspace facts: {error}")))
}

const fn annotation_probing_fact(probing: MarkerProbing) -> AnnotationProbingFact {
    match probing {
        MarkerProbing::SourceCallsite => AnnotationProbingFact::SourceCallsite,
        MarkerProbing::MacroDefinitionFirst => AnnotationProbingFact::MacroDefinitionFirst,
    }
}

const fn unavailable_marker_evidence() -> MarkerEvidenceState {
    MarkerEvidenceState::Unverified(UnverifiedMarkerProbeReason::NoUsableSourceSpan)
}

fn merge_marker_evidence(
    left: MarkerEvidenceState,
    right: MarkerEvidenceState,
) -> MarkerEvidenceState {
    match (left, right) {
        (MarkerEvidenceState::Present, _) | (_, MarkerEvidenceState::Present) => {
            MarkerEvidenceState::Present
        }
        (MarkerEvidenceState::Unverified(left), MarkerEvidenceState::Unverified(right)) => {
            MarkerEvidenceState::Unverified(left.merge(right))
        }
        (unverified @ MarkerEvidenceState::Unverified(_), MarkerEvidenceState::VerifiedAbsent)
        | (MarkerEvidenceState::VerifiedAbsent, unverified @ MarkerEvidenceState::Unverified(_)) => {
            unverified
        }
        (MarkerEvidenceState::VerifiedAbsent, MarkerEvidenceState::VerifiedAbsent) => {
            MarkerEvidenceState::VerifiedAbsent
        }
    }
}

fn effect_marker_evidence(
    artifact: &ArtifactFacts,
    owner: StableFunctionId,
    effect: EffectId,
    kind: AnnotationFactKind,
    probing: AnnotationProbingFact,
) -> MarkerEvidenceState {
    artifact
        .source_marker_evidence_state(owner, kind, AnnotationTargetFact::Effect(effect), probing)
        .unwrap_or_else(unavailable_marker_evidence)
}

fn raw_call_marker_evidence(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    invocation: crate::trace::InvocationId,
    call: crate::artifact::CallId,
    kind: AnnotationFactKind,
    probing: AnnotationProbingFact,
) -> MarkerEvidenceState {
    let owner = graph.stable_function(graph.invocation(invocation).caller());
    artifact
        .source_marker_evidence_state(owner, kind, AnnotationTargetFact::Call(call), probing)
        .unwrap_or_else(unavailable_marker_evidence)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "annotation kind is an owned fact key"
)]
fn obligation_marker_evidence(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    source_invocation: Option<crate::trace::InvocationId>,
    source_calls: impl IntoIterator<Item = crate::artifact::CallId>,
    kind: AnnotationFactKind,
    probing: AnnotationProbingFact,
) -> Option<MarkerEvidenceState> {
    let invocation = source_invocation?;
    Some(
        source_calls
            .into_iter()
            .map(|call| {
                raw_call_marker_evidence(artifact, graph, invocation, call, kind.clone(), probing)
            })
            .reduce(merge_marker_evidence)
            .unwrap_or_else(unavailable_marker_evidence),
    )
}

struct ActiveNodeFindings {
    concrete: Vec<InterpretedFinding>,
    obligations: Vec<InterpretedFinding>,
}

/// Visit each active node once. Keep obligation findings separate so callers can
/// retain their position after coverage and marker findings in the report.
#[allow(clippy::too_many_arguments, reason = "report inputs remain explicit")]
fn active_node_findings(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    metadata: &EffectMetadata,
    tracked: &TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    trace: &ConcreteTrace,
    root_function: crate::trace::FunctionId,
    active_nodes: &[TraceNodeId],
    root: &InterpretationRoot,
    marker_probing: AnnotationProbingFact,
    trace_steps: &mut TraceStepCache,
) -> ActiveNodeFindings {
    let mut findings = ActiveNodeFindings {
        concrete: Vec::new(),
        obligations: Vec::new(),
    };
    for &node in active_nodes {
        let Some(trace_node) = trace.node(node) else {
            continue;
        };
        match trace_node.state() {
            TrackedState::Concrete(_) => findings.concrete.extend(concrete_node_finding(
                artifact,
                graph,
                annotations,
                metadata,
                tracked.concrete(),
                trace,
                node,
                marker_probing,
                trace_steps,
            )),
            TrackedState::Obligation(_) => findings.obligations.extend(
                obligation_node_findings(
                    artifact,
                    graph,
                    annotations,
                    tracked,
                    metadata,
                    trace,
                    root_function,
                    node,
                    root,
                    marker_probing,
                    trace_steps,
                )
                .into_iter()
                .flatten(),
            ),
        }
    }
    findings
}

fn concrete_path(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    trace: &ConcreteTrace,
    node: TraceNodeId,
    trace_steps: &mut TraceStepCache<'_>,
) -> Option<InterpretedTrace> {
    let (ticket, replay) = trace_steps.witness();
    if !trace_steps.selected(ticket) {
        return None;
    }
    let mut trace_path = if replay || ticket.is_none() {
        trace_path_cached(artifact, graph, trace, node, trace_steps)
    } else if let Some((outer, source)) = compact_endpoints(trace, node)
        && trace_steps.contains(graph, trace, outer)
    {
        render_trace_edges(
            artifact,
            graph,
            trace,
            std::iter::once(outer).chain((outer != source).then_some(source)),
            trace_steps,
        )
    } else {
        let edges = diagnostic_edges(
            graph,
            trace,
            shortest_predecessors(graph, trace, node, None),
            trace_steps,
        );
        render_trace_edges(artifact, graph, trace, edges, trace_steps)
    };
    trace_path.witness = ticket;
    Some(trace_path)
}

/// Projects every registered effect from the common fact vocabulary emitted
/// by its compiler passes; presentation compatibility is applied later.
#[allow(clippy::too_many_arguments, reason = "report inputs remain explicit")]
fn concrete_node_finding(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    metadata: &EffectMetadata,
    concrete: &crate::effects::concrete::ConcreteEffect<'_>,
    trace: &ConcreteTrace,
    node: TraceNodeId,
    marker_probing: AnnotationProbingFact,
    trace_steps: &mut TraceStepCache,
) -> Option<InterpretedFinding> {
    let effect_key = &metadata.key;
    let trace_node = trace.node(node)?;
    let TrackedState::Concrete(_) = trace_node.state() else {
        return None;
    };
    let TrackedOrigin::Concrete(origin) = *trace_node.origin() else {
        return None;
    };
    let mut trace_path = concrete_path(artifact, graph, trace, node, trace_steps)?;
    match origin {
        ConcreteSource::Effect { owner, effect } => {
            let (body, fact) = effect_fact(artifact, owner, effect)?;
            if &fact.effect != effect_key {
                return None;
            }
            append_effect_provenance(body, fact, &mut trace_path);
            append_effect_operation(body, fact, &mut trace_path);
            Some(InterpretedFinding {
                effect: metadata.clone(),
                kind: InterpretedFindingKind::Operation {
                    operation: fact.kind.clone(),
                },
                function: owner,
                function_path: body.display_path.clone(),
                callee: None,
                source_range: fact.source_range.clone(),
                contract_source_range: None,
                marker_evidence: Some(effect_marker_evidence(
                    artifact,
                    owner,
                    effect,
                    AnnotationFactKind::new(effect_key.clone(), AnnotationRole::Justification),
                    marker_probing,
                )),
                trace: trace_path,
                missing_requirements: Vec::new(),
                requirements: Vec::new(),
            })
        }
        ConcreteSource::Invocation { invocation, call } => {
            let source = concrete.invocation_source(invocation, call)?;
            if invocation_source_has_contract(graph, annotations, source, effect_key) {
                return None;
            }
            let edge = source.edge();
            let invocation_effect = edge
                .invocation_effects
                .iter()
                .find(|fact| &fact.effect == effect_key)?;
            let operation = invocation_effect.kind.clone();
            let missing_required_documentation =
                invocation_effect.requires_documented_obligation && source.target().is_some();
            let owner = graph.stable_function(graph.invocation(invocation).caller());
            let body = artifact.function_body(owner)?;
            append_call_trace(artifact, owner, edge, &mut trace_path);
            if missing_required_documentation {
                return undocumented_invocation_finding(
                    artifact, graph, metadata, source, invocation, trace_path,
                );
            }
            Some(InterpretedFinding {
                effect: metadata.clone(),
                kind: InterpretedFindingKind::Invocation { operation },
                function: owner,
                function_path: body.display_path.clone(),
                callee: source.target().map(interpreted_callee).or_else(|| {
                    (edge.indirect_kind
                        == Some(crate::artifact::IndirectCallKindFact::FunctionPointer))
                    .then(|| InterpretedCallee {
                        function: None,
                        path: String::from("opaque function pointer"),
                    })
                }),
                source_range: edge.source_range.clone(),
                contract_source_range: None,
                marker_evidence: Some(raw_call_marker_evidence(
                    artifact,
                    graph,
                    invocation,
                    call,
                    AnnotationFactKind::new(effect_key.clone(), AnnotationRole::Justification),
                    marker_probing,
                )),
                trace: trace_path,
                missing_requirements: Vec::new(),
                requirements: Vec::new(),
            })
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "route policy and witness projection are independent inputs"
)]
fn justified_undocumented_invocation_findings(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    metadata: &EffectMetadata,
    concrete: &crate::effects::concrete::ConcreteEffect<'_>,
    trace: &ConcreteTrace,
    root_function: crate::trace::FunctionId,
    cache: &mut TraceStepCache<'_>,
) -> Vec<InterpretedFinding> {
    trace
        .handled()
        .filter_map(|handled| {
            let (
                TrackedOrigin::Concrete(ConcreteSource::Invocation { invocation, call }),
                TrackedTermination::Concrete(
                    crate::effects::concrete::ConcreteTermination::Justification(_),
                ),
            ) = (handled.origin(), handled.termination())
            else {
                return None;
            };
            let source = concrete.invocation_source(*invocation, *call)?;
            let invocation_effect = source
                .edge()
                .invocation_effects
                .iter()
                .find(|fact| fact.effect == metadata.key)?;
            if !invocation_effect.requires_documented_obligation
                || source.target().is_none()
                || invocation_source_has_contract(graph, annotations, source, &metadata.key)
            {
                return None;
            }
            let owner = graph.invocation(*invocation).caller();
            let mut path = audited_path_from_root(
                artifact,
                graph,
                root_function,
                owner,
                |function, provenance| concrete.is_opaque_on_path(function, provenance),
                RouteAttribution::Definition(|function| concrete.is_trusted_function(function)),
                |candidate| concrete.is_ignored_invocation(candidate),
                cache.path_detail(),
            )?;
            append_call_trace(
                artifact,
                graph.stable_function(owner),
                source.edge(),
                &mut path,
            );
            undocumented_invocation_finding(artifact, graph, metadata, source, *invocation, path)
        })
        .collect()
}

fn undocumented_invocation_finding(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    metadata: &EffectMetadata,
    source: &InvocationSourceBranch,
    invocation: crate::trace::InvocationId,
    trace: InterpretedTrace,
) -> Option<InterpretedFinding> {
    let edge = source.edge();
    let invocation_effect = edge
        .invocation_effects
        .iter()
        .find(|fact| fact.effect == metadata.key)?;
    let owner = graph.stable_function(graph.invocation(invocation).caller());
    let body = artifact.function_body(owner)?;
    Some(InterpretedFinding {
        effect: metadata.clone(),
        kind: InterpretedFindingKind::UndocumentedInvocation {
            operation: invocation_effect.kind.clone(),
        },
        function: owner,
        function_path: body.display_path.clone(),
        callee: source.target().map(interpreted_callee),
        source_range: edge.source_range.clone(),
        contract_source_range: None,
        marker_evidence: None,
        trace,
        missing_requirements: Vec::new(),
        requirements: Vec::new(),
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "root-scoped coverage reuses precomputed definition aliases with domain policy"
)]
fn unresolved_call_target_findings(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    root_function: crate::trace::FunctionId,
    metadata: &EffectMetadata,
    config: &EffectConfig,
    namespaces: &DefinitionNamespaceIndex,
    is_opaque: impl Fn(FunctionId, &EffectProvenance) -> bool + Copy,
    is_trusted_coverage_body: impl Fn(FunctionId) -> bool + Copy,
    is_ignored_invocation: impl Fn(crate::trace::InvocationId) -> bool + Copy,
    source_filter: &EffectSourceFilter<'_>,
    source_context: &SourceFilterContext<'_>,
    cache: &mut TraceStepCache<'_>,
) -> Vec<InterpretedFinding> {
    graph
        .invocations()
        .filter(|invocation| invocation.is_unresolved())
        .filter(|invocation| !is_ignored_invocation(invocation.id()))
        .flat_map(|invocation| {
            let resolution = invocation.resolution();
            let partially_resolved = match resolution {
                InvocationResolution::Resolved => return Vec::new(),
                InvocationResolution::PartiallyResolved { .. } => true,
                InvocationResolution::Unresolved { .. } => false,
            };
            let owner = graph.stable_function(invocation.caller());
            if !source_filter.allows(owner, source_context) {
                return Vec::new();
            }
            let Some(body) = artifact.function_body(owner) else {
                return Vec::new();
            };
            let ignored = config
                .ignored_namespaces()
                .best_candidates_match(namespaces.candidates(owner))
                .is_some();
            if ignored {
                return Vec::new();
            }
            let Some(base_trace) = audited_path_from_root(
                artifact,
                graph,
                root_function,
                invocation.caller(),
                is_opaque,
                RouteAttribution::Coverage(is_trusted_coverage_body),
                is_ignored_invocation,
                cache.path_detail(),
            ) else {
                return Vec::new();
            };
            let mut seen_surfaces = BTreeSet::new();
            graph
                .source_edges(invocation.id())
                .iter()
                .filter_map(|edge| unresolved_source_reason(edge).map(|reason| (edge, reason)))
                .filter_map(|(edge, reason)| {
                    if reason == UnresolvedCallTargetReason::UnavailableBody
                        || unresolved_source_is_covered(
                            edge,
                            annotations,
                            &metadata.key,
                            config,
                            namespaces,
                        )
                    {
                        return None;
                    }
                    let site = unresolved_call_site(partially_resolved, reason)?;
                    let surface = invocation_surface(edge);
                    let opaque_description = surface.is_none().then(|| match &edge.target {
                        CallTargetFact::OpaqueBoundary { description, .. } => description.clone(),
                        CallTargetFact::Function(_) => String::new(),
                    });
                    seen_surfaces
                        .insert((
                            site,
                            surface.map(|target| target.function),
                            opaque_description,
                        ))
                        .then_some((edge, site))
                })
                .map(|(edge, site)| {
                    let mut trace = base_trace.clone();
                    append_call_trace(artifact, owner, edge, &mut trace);
                    InterpretedFinding {
                        effect: metadata.clone(),
                        kind: InterpretedFindingKind::UnresolvedCallTarget { site },
                        function: owner,
                        function_path: body.display_path.clone(),
                        callee: invocation_surface(edge).map(interpreted_callee),
                        source_range: edge.source_range.clone(),
                        contract_source_range: None,
                        marker_evidence: None,
                        trace,
                        missing_requirements: Vec::new(),
                        requirements: Vec::new(),
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn unresolved_source_reason(
    edge: &crate::artifact::CallFact,
) -> Option<UnresolvedCallTargetReason> {
    if !matches!(edge.target, CallTargetFact::OpaqueBoundary { .. }) {
        return None;
    }
    if edge.indirect_kind == Some(crate::artifact::IndirectCallKindFact::DynamicDispatch) {
        return Some(UnresolvedCallTargetReason::DynamicDispatch);
    }
    if edge.indirect_kind == Some(crate::artifact::IndirectCallKindFact::FunctionPointer) {
        return Some(UnresolvedCallTargetReason::FunctionPointer);
    }
    if edge.declaration_target.is_some() {
        return Some(UnresolvedCallTargetReason::GenericDispatch);
    }
    if edge
        .target
        .function_target()
        .is_some_and(|target| !target.attributes.is_foreign && !target.attributes.has_rust_body)
    {
        return Some(UnresolvedCallTargetReason::UnavailableBody);
    }
    Some(UnresolvedCallTargetReason::Opaque)
}

fn unresolved_source_is_covered(
    edge: &crate::artifact::CallFact,
    annotations: &AnnotationIndex,
    effect: &EffectKey,
    config: &EffectConfig,
    namespaces: &DefinitionNamespaceIndex,
) -> bool {
    let Some(declaration) = invocation_surface(edge) else {
        return false;
    };
    if annotations
        .function_contracts(declaration.function, effect)
        .next()
        .is_some()
    {
        return true;
    }

    let candidates = namespaces.candidates(declaration.function);
    config
        .ignored_namespaces()
        .best_candidates_match(candidates)
        .is_some()
        || config
            .trusted_boundary_namespaces()
            .best_candidates_match(candidates)
            .is_some()
}

fn invocation_surface(edge: &crate::artifact::CallFact) -> Option<&FunctionTargetFact> {
    edge.declaration_target
        .as_ref()
        .or_else(|| edge.target.function_target())
}

fn unresolved_call_site(
    partially_resolved: bool,
    reason: UnresolvedCallTargetReason,
) -> Option<UnresolvedCallSite> {
    let coverage = if partially_resolved {
        UnresolvedCallCoverage::Partial
    } else {
        UnresolvedCallCoverage::None
    };
    let mechanism = match reason {
        UnresolvedCallTargetReason::FunctionPointer => UnresolvedCallMechanism::FunctionPointer,
        UnresolvedCallTargetReason::DynamicDispatch => UnresolvedCallMechanism::DynamicDispatch,
        UnresolvedCallTargetReason::GenericDispatch => UnresolvedCallMechanism::GenericDispatch,
        UnresolvedCallTargetReason::Opaque => UnresolvedCallMechanism::Opaque,
        UnresolvedCallTargetReason::UnavailableBody => return None,
    };
    Some(UnresolvedCallSite {
        coverage,
        mechanism,
    })
}

#[allow(clippy::too_many_arguments)]
#[allow(
    clippy::too_many_lines,
    reason = "obligation findings project one stateful domain from the unified effect trace"
)]
fn obligation_node_findings<C, O: Clone, S, T>(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    tracked: &TrackedEffect<'_, '_, C>,
    metadata: &EffectMetadata,
    trace: &EffectTrace<TrackedOrigin<O>, TrackedState<S>, TrackedTermination<T>>,
    root_function: crate::trace::FunctionId,
    node: TraceNodeId,
    root: &InterpretationRoot,
    marker_probing: AnnotationProbingFact,
    trace_steps: &mut TraceStepCache,
) -> Option<Vec<InterpretedFinding>> {
    let trace_node = trace.node(node)?;
    let state = trace_node.state().obligation()?;
    let contract = tracked.obligations().contract(state.contract())?;
    let annotation = annotations.contract(contract.id().annotation())?;
    if contract.applies_to(root_function) {
        return None;
    }
    let mut findings = Vec::new();
    let mut project = |edges: &[TraceEdge], ticket, cache: &mut TraceStepCache| {
        let source = edges
            .iter()
            .rev()
            .find_map(|edge| match edge.propagation() {
                PropagationEdge::Invocation(invocation) => {
                    Some((invocation, trace.node(edge.from()).unwrap().function()))
                }
                _ => None,
            });
        let marker_evidence = source.and_then(|(invocation, target)| {
            obligation_marker_evidence(
                artifact,
                graph,
                Some(invocation),
                graph.raw_calls_reaching(invocation, target),
                AnnotationFactKind::new(state.effect().clone(), AnnotationRole::Justification),
                marker_probing,
            )
        });
        let mut path = render_trace_edges(artifact, graph, trace, edges.iter().copied(), cache);
        path.witness = ticket;
        findings.extend(obligation_path_findings(
            artifact,
            metadata,
            root,
            state,
            annotation,
            path,
            marker_evidence,
        ));
    };
    let hops = match trace_steps.projection {
        TraceProjection::Full => trace.predecessors(node).collect(),
        _ => diagnostic_hops(graph, trace, node, trace_steps),
    };
    for_each_obligation_path(trace, hops, |edges| {
        let (ticket, replay) = trace_steps.witness();
        if !trace_steps.selected(ticket) {
            return;
        }
        if replay {
            let mut chosen = edges.iter().copied().peekable();
            let path: Vec<_> = shortest_predecessors(graph, trace, node, None)
                .map(|edge| {
                    chosen
                        .next_if(|choice| choice.to() == edge.to())
                        .unwrap_or(edge)
                })
                .collect();
            project(&path, ticket, trace_steps);
        } else if ticket.is_some() {
            let compact = diagnostic_edges(graph, trace, edges.iter().copied(), trace_steps);
            project(&compact, ticket, trace_steps);
        } else {
            project(edges, ticket, trace_steps);
        }
    });
    Some(findings)
}

/// Enumerate parallel edge choices only for a path that will be reported.
/// All alternatives in a hop reconnect to the same predecessor node.
fn for_each_obligation_path<O, S, T>(
    trace: &EffectTrace<O, S, T>,
    mut path: Vec<TraceEdge>,
    mut emit: impl FnMut(&[TraceEdge]),
) {
    let mut alternatives: Vec<_> = path
        .iter()
        .enumerate()
        .filter_map(|(index, &edge)| Some((index, edge, trace.siblings.get(&edge.to())?, 0)))
        .collect();
    loop {
        emit(&path);
        let mut advanced = false;
        for (index, first, siblings, choice) in &mut alternatives {
            if let Some(id) = siblings.get(*choice) {
                path[*index] = *trace.edge(*id).unwrap();
                *choice += 1;
                advanced = true;
                break;
            }
            *choice = 0;
            path[*index] = *first;
        }
        if !advanced {
            break;
        }
    }
}

fn obligation_path_findings(
    artifact: &ArtifactFacts,
    metadata: &EffectMetadata,
    root: &InterpretationRoot,
    state: &crate::effects::obligation::ObligationState,
    annotation: &crate::annotations::FunctionContractAnnotation,
    path: InterpretedTrace,
    marker_evidence: Option<MarkerEvidenceState>,
) -> Vec<InterpretedFinding> {
    let missing_requirements = state
        .remaining()
        .filter_map(|index| annotation.requirements().get(index).cloned())
        .collect::<Vec<_>>();
    let requirements = annotation.requirements().to_vec();
    let target_function = path
        .steps
        .last()
        .and_then(|step| step.target)
        .unwrap_or(annotation.owner());
    let target_path = path
        .steps
        .last()
        .and_then(|step| step.target_path.clone())
        .or_else(|| {
            function_presentation(artifact, annotation.owner())
                .map(|presentation| presentation.path.to_owned())
        })
        .unwrap_or_else(|| format!("{:?}", annotation.owner()));
    let (function, function_path, source_range) =
        path.steps
            .last()
            .map_or((root.function, root.path.clone(), None), |step| {
                (
                    step.caller,
                    step.caller_path.clone(),
                    step.source_range.clone(),
                )
            });
    let finding = InterpretedFinding {
        effect: metadata.clone(),
        kind: InterpretedFindingKind::DocumentedObligation,
        function,
        function_path,
        callee: Some(InterpretedCallee {
            function: Some(target_function),
            path: target_path,
        }),
        source_range,
        contract_source_range: annotation.source_range().cloned(),
        marker_evidence,
        trace: path,
        missing_requirements,
        requirements,
    };
    let mut requirement_groups =
        std::collections::BTreeMap::<String, Vec<crate::artifact::ContractRequirementFact>>::new();
    for requirement in annotation.requirements() {
        requirement_groups
            .entry(normalize_requirement_name(&requirement.name))
            .or_default()
            .push(requirement.clone());
    }
    let ambiguous = requirement_groups
        .into_iter()
        .filter(|(name, requirements)| !name.is_empty() && requirements.len() > 1)
        .collect::<Vec<_>>();
    if ambiguous.is_empty() {
        return vec![finding];
    }
    ambiguous
        .into_iter()
        .map(|(normalized_name, requirements)| InterpretedFinding {
            kind: InterpretedFindingKind::AmbiguousRequirement { normalized_name },
            function: annotation.owner(),
            function_path: function_presentation(artifact, annotation.owner()).map_or_else(
                || format!("{:?}", annotation.owner()),
                |presentation| presentation.path.to_owned(),
            ),
            source_range: annotation.source_range().cloned(),
            marker_evidence: None,
            missing_requirements: Vec::new(),
            requirements,
            ..finding.clone()
        })
        .collect()
}

struct FunctionPresentation<'artifact> {
    path: &'artifact str,
}

fn function_presentation(
    artifact: &ArtifactFacts,
    function: StableFunctionId,
) -> Option<FunctionPresentation<'_>> {
    if let Some(body) = artifact.function_body(function) {
        return Some(FunctionPresentation {
            path: &body.display_path,
        });
    }
    artifact
        .functions
        .iter()
        .flat_map(|body| {
            body.contract_declaration
                .iter()
                .chain(body.calls.iter().flat_map(|call| {
                    [
                        call.target.function_target(),
                        call.declaration_target.as_ref(),
                    ]
                    .into_iter()
                    .flatten()
                }))
        })
        .find(|target| target.function.def_path_hash == function.def_path_hash)
        .map(|target| FunctionPresentation {
            path: &target.display_path,
        })
}

fn invocation_source_has_contract(
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    source: &InvocationSourceBranch,
    effect: &EffectKey,
) -> bool {
    let edge = source.edge();
    if let CallTargetFact::Function(target) = &edge.target
        && edge.kind != crate::artifact::CallKindFact::DropInPlace
    {
        return graph.function(target.function).is_some_and(|function| {
            annotations
                .effective_contract(graph, function, effect)
                .is_some()
        });
    }

    invocation_surface(edge).is_some_and(|declaration| {
        annotations
            .function_contracts(declaration.function, effect)
            .next()
            .is_some()
    })
}

/// Report-only projection of a completed trace, shared by all root aliases and
/// finding collectors. Buckets preserve trace insertion order.
struct ActiveRootNodeIndex {
    by_function: Vec<Vec<TraceNodeId>>,
}

impl ActiveRootNodeIndex {
    fn new<O: Clone, S, T>(trace: &EffectTrace<O, S, T>, function_count: usize) -> Self {
        let mut suppressed = vec![false; trace.nodes().len()];
        for handled in trace.handled() {
            if let (TerminationSite::Function(function), Some(node)) =
                (handled.site(), handled.node())
                && trace
                    .node(node)
                    .is_some_and(|node| node.function() == *function)
            {
                suppressed[node.index()] = true;
            }
        }
        let mut by_function = vec![Vec::new(); function_count];
        for (index, node) in trace.nodes().enumerate() {
            if !suppressed[index] {
                by_function[node.function().index()].push(TraceNodeId(index));
            }
        }
        Self { by_function }
    }

    fn nodes(&self, function: crate::trace::FunctionId) -> &[TraceNodeId] {
        &self.by_function[function.index()]
    }
}

struct AdditionalCompleteness {
    reasons: Vec<IncompleteReason>,
}

struct MissingBodyBoundary {
    function: StableFunctionId,
    path: String,
    source_range: Option<crate::artifact::SourceRangeFact>,
    trace: InterpretedTrace,
}

impl MissingBodyBoundary {
    fn into_reason(self) -> IncompleteReason {
        IncompleteReason::MissingBody {
            function: self.function,
            path: self.path,
            source_range: self.source_range,
            trace: self.trace,
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "managed-body completeness joins ownership, domain policy, and root projection"
)]
fn missing_body_reasons(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    namespaces: &DefinitionNamespaceIndex,
    dependencies: &ArtifactAnalysisGraph,
    local_stable_crate_id: u64,
    roots: &[FunctionId],
    requires_defining_body: bool,
    effect_config: &EffectConfig,
    cache: &mut TraceStepCache<'_>,
) -> Vec<IncompleteReason> {
    let is_trusted = |function: FunctionId, path: &EffectProvenance| {
        trusted_boundary(graph.stable_function(function), namespaces, effect_config)
            && path.allows(graph, EvidenceContext::TrustedBoundary { function })
    };
    let mut boundaries = BTreeMap::<StableFunctionId, MissingBodyBoundary>::new();
    for body in graph.included_body_facts(artifact) {
        let Some(caller) = graph.function(body.function) else {
            continue;
        };
        for call in &body.calls {
            if !call_reaches_function_body(call.kind) {
                continue;
            }
            let CallTargetFact::Function(target) = &call.target else {
                continue;
            };
            if target.attributes.is_foreign
                || !target.attributes.has_rust_body
                || !is_managed_function(target.function, local_stable_crate_id, dependencies)
            {
                continue;
            }
            let body_is_available = if requires_defining_body {
                artifact.defining_function_body(target.function).is_some()
            } else {
                artifact.function_body(target.function).is_some()
            };
            if body_is_available {
                continue;
            }
            if trusted_boundary(target.function, namespaces, effect_config) {
                continue;
            }
            let Some(mut trace) = roots
                .iter()
                .copied()
                .filter_map(|root| {
                    let source = graph.function(target.function)?;
                    let mut provenance = EffectProvenance::for_coverage(graph, source);
                    if let Some(invocation) = graph.invocation_for_raw_call(body.function, call.id)
                    {
                        provenance.cross_invocation(graph, invocation, source);
                    }
                    let is_trusted_body = |function| {
                        configured_body_trust(graph, namespaces, effect_config, function)
                    };
                    provenance.enter_coverage(graph, caller, is_trusted_body(caller));
                    path_from_root_until(
                        artifact,
                        graph,
                        root,
                        caller,
                        provenance,
                        is_trusted,
                        RouteAttribution::Coverage(is_trusted_body),
                        |_| false,
                        cache.path_detail(),
                    )
                })
                .min_by_key(InterpretedTrace::full_len)
            else {
                continue;
            };
            append_call_trace(artifact, body.function, call, &mut trace);
            let candidate = MissingBodyBoundary {
                function: target.function,
                path: target.display_path.clone(),
                source_range: trace
                    .steps
                    .last()
                    .and_then(|step| step.source_range.clone()),
                trace,
            };
            match boundaries.entry(target.function) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(candidate);
                }
                std::collections::btree_map::Entry::Occupied(mut entry)
                    if missing_body_boundary_is_shorter(&candidate, entry.get()) =>
                {
                    entry.insert(candidate);
                }
                std::collections::btree_map::Entry::Occupied(_) => {}
            }
        }
    }
    boundaries
        .into_values()
        .map(MissingBodyBoundary::into_reason)
        .collect()
}

fn missing_body_boundary_is_shorter(
    candidate: &MissingBodyBoundary,
    current: &MissingBodyBoundary,
) -> bool {
    candidate
        .trace
        .full_len()
        .cmp(&current.trace.full_len())
        .then_with(|| candidate.path.cmp(&current.path))
        .is_lt()
}

fn trusted_boundary(
    function: StableFunctionId,
    namespaces: &DefinitionNamespaceIndex,
    effect_config: &EffectConfig,
) -> bool {
    let candidates = namespaces.candidates(function);
    effect_config
        .trusted_boundary_namespaces()
        .best_candidates_match(candidates)
        .is_some()
}

fn is_managed_function(
    function: StableFunctionId,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
) -> bool {
    let stable_crate_id = function.def_path_hash.stable_crate_id();
    stable_crate_id == local_stable_crate_id
        || dependencies
            .artifact_info_by_stable_crate_id(stable_crate_id)
            .is_some()
}

const fn call_reaches_function_body(kind: crate::artifact::CallKindFact) -> bool {
    matches!(
        kind,
        crate::artifact::CallKindFact::ModeledCall
            | crate::artifact::CallKindFact::DirectCall
            | crate::artifact::CallKindFact::TailCall
            | crate::artifact::CallKindFact::Drop
            | crate::artifact::CallKindFact::DropInPlace
            | crate::artifact::CallKindFact::IndirectCall
            | crate::artifact::CallKindFact::ConstBody
    )
}

fn completeness<O: Clone, S, T>(
    artifact: &ArtifactFacts,
    trace: &EffectTrace<O, S, T>,
    graph: &InvocationGraph,
    roots: &[FunctionId],
    options: TraceOptions,
    additional: AdditionalCompleteness,
    cache: &mut TraceStepCache<'_>,
) -> DomainCompleteness {
    let mut reasons = trace_limit_reasons(artifact, trace, graph, roots, options, |_| true, cache);
    reasons.extend(additional.reasons);
    DomainCompleteness {
        complete: reasons.is_empty(),
        reasons,
    }
}

fn trace_limit_reasons<O: Clone, S, T>(
    artifact: &ArtifactFacts,
    trace: &EffectTrace<O, S, T>,
    graph: &InvocationGraph,
    roots: &[FunctionId],
    options: TraceOptions,
    includes_state: impl Fn(&S) -> bool,
    cache: &mut TraceStepCache<'_>,
) -> Vec<IncompleteReason> {
    [
        (
            crate::trace::UnknownBoundaryKind::TraceDepth,
            TraceLimitValue::Depth(options.max_depth),
        ),
        (
            crate::trace::UnknownBoundaryKind::TraceStateBudget,
            TraceLimitValue::StateBudget(options.state_budget),
        ),
    ]
    .into_iter()
    .filter_map(|(boundary_kind, limit)| {
        let detail = cache.path_detail();
        let mut root_paths = HashMap::new();
        trace
            .unknown()
            .filter(|unknown| {
                unknown.boundary().kind() == boundary_kind && includes_state(unknown.state())
            })
            .filter_map(|unknown| {
                let path = root_paths.entry(unknown.function()).or_insert_with(|| {
                    roots
                        .iter()
                        .copied()
                        .filter_map(|root| {
                            path_from_root(
                                artifact,
                                graph,
                                root,
                                unknown.function(),
                                PathDetail {
                                    compact: cache.can_contain,
                                    ticket: None,
                                },
                            )
                            .map(|path| (root, path))
                        })
                        .min_by_key(|(_, path)| path.full_len())
                });
                let length = path.as_ref()?.1.full_len()
                    + unknown.node().map_or(0, |node| {
                        shortest_predecessors(graph, trace, node, None)
                            .map(|edge| edge_length(graph, trace, edge))
                            .sum::<usize>()
                    });
                Some((unknown, length))
            })
            .min_by(|(left, left_length), (right, right_length)| {
                left_length.cmp(right_length).then_with(|| {
                    display_path(artifact, graph.stable_function(left.function())).cmp(
                        &display_path(artifact, graph.stable_function(right.function())),
                    )
                })
            })
            .map(|(unknown, _)| {
                let (root, prefix) = root_paths[&unknown.function()]
                    .as_ref()
                    .expect("reachable frontier");
                let prefix = if detail.compact.is_some() {
                    prefix.clone()
                } else {
                    path_from_root(artifact, graph, *root, unknown.function(), detail)
                        .expect("reachable frontier")
                };
                trace_frontier(
                    artifact,
                    graph,
                    trace,
                    prefix,
                    unknown.node(),
                    unknown.function(),
                    detail,
                )
            })
            .map(|frontier| match limit {
                TraceLimitValue::Depth(max_depth) => IncompleteReason::TraceDepth {
                    max_depth,
                    frontier,
                },
                TraceLimitValue::StateBudget(budget) => {
                    IncompleteReason::TraceStateBudget { budget, frontier }
                }
            })
    })
    .collect()
}

#[derive(Clone, Copy)]
enum TraceLimitValue {
    Depth(usize),
    StateBudget(usize),
}

fn trace_frontier<O: Clone, S, T>(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    mut path: InterpretedTrace,
    node: Option<crate::trace::TraceNodeId>,
    function: FunctionId,
    detail: PathDetail<'_>,
) -> TraceFrontier {
    path.witness = detail.ticket;
    if let Some(node) = node {
        let mut traced = project_suffix(artifact, graph, trace, node, None, detail);
        path.omitted_steps += traced.omitted_steps;
        path.steps.append(&mut traced.steps);
    }
    let function = graph.stable_function(function);
    TraceFrontier {
        function,
        path: display_path(artifact, function),
        source_range: artifact
            .function_body(function)
            .and_then(|body| body.source_range.clone()),
        trace: path,
    }
}

fn edge_length<O, S, T>(
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    edge: TraceEdge,
) -> usize {
    match edge.propagation() {
        PropagationEdge::Invocation(invocation) => graph
            .source_edge(invocation, trace.node(edge.from()).unwrap().function())
            .map_or(0, |source| source.macro_expansions.len() + 1),
        PropagationEdge::TransparentBody(_) => 1,
        PropagationEdge::Handoff => unreachable!("handoffs end the path"),
    }
}

fn shortest_predecessors<'a, O, S, T>(
    graph: &'a InvocationGraph,
    trace: &'a EffectTrace<O, S, T>,
    node: TraceNodeId,
    source: Option<crate::trace::InvocationId>,
) -> impl Iterator<Item = TraceEdge> + 'a {
    let source_hop = source.and_then(|invocation| Some((trace.source_hop(node)?.to(), invocation)));
    trace.predecessors(node).map(move |edge| {
        if !trace.siblings.contains_key(&edge.to()) {
            return edge;
        }
        if let Some((node, invocation)) = source_hop
            && edge.to() == node
        {
            return trace
                .incoming_edges(edge.to())
                .find(|sibling| sibling.propagation() == PropagationEdge::Invocation(invocation))
                .expect("a marker witness identifies a source in the group");
        }
        trace
            .incoming_edges(edge.to())
            .min_by_key(|&candidate| edge_length(graph, trace, candidate))
            .expect("every hop includes its primary edge")
    })
}

/// Rendered edges are immutable for one composed artifact. Stable caller,
/// body-local call, concrete target and kind identify the source projection;
/// graph-local invocation IDs deliberately do not appear in this key.
#[derive(Default)]
struct TraceStepCache<'a> {
    can_contain: Option<&'a ContainmentCheck<'a>>,
    projection: TraceProjection,
    next_witness: usize,
    edges: FxHashMap<
        (
            StableFunctionId,
            crate::artifact::CallId,
            StableFunctionId,
            crate::artifact::CallKindFact,
        ),
        Vec<Arc<InterpretedTraceStep>>,
    >,
}

#[derive(Clone, Copy, Default)]
struct PathDetail<'a> {
    ticket: Option<usize>,
    compact: Option<&'a ContainmentCheck<'a>>,
}

impl<'a> TraceStepCache<'a> {
    fn path_detail(&mut self) -> PathDetail<'a> {
        let (ticket, replay) = self.witness();
        PathDetail {
            ticket,
            compact: if ticket.is_some() && !replay {
                self.can_contain
            } else {
                None
            },
        }
    }
}

impl TraceStepCache<'_> {
    fn selected(&self, ticket: Option<usize>) -> bool {
        !matches!(self.projection, TraceProjection::Replay(selected) if ticket != Some(selected))
    }

    fn contains<O, S, T>(
        &self,
        graph: &InvocationGraph,
        trace: &EffectTrace<O, S, T>,
        edge: TraceEdge,
    ) -> bool {
        let PropagationEdge::Invocation(id) = edge.propagation() else {
            return false;
        };
        let target = trace.node(edge.from()).unwrap().function();
        graph.source_edge(id, target).is_some_and(|call| {
            self.can_contain
                .is_some_and(|check| check(graph.stable_function(graph.caller(id)), call.id))
        })
    }

    fn witness(&mut self) -> (Option<usize>, bool) {
        if matches!(self.projection, TraceProjection::Full) {
            return (None, false);
        }
        let ordinal = self.next_witness;
        self.next_witness += 1;
        (
            Some(ordinal),
            matches!(self.projection, TraceProjection::Replay(selected) if selected == ordinal),
        )
    }
}

/// Vary only hops which can provide an endpoint, containment, or evidence.
fn diagnostic_hops<O, S, T>(
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    node: TraceNodeId,
    cache: &TraceStepCache<'_>,
) -> Vec<TraceEdge> {
    if let Some((outer, source)) = compact_endpoints(trace, node)
        && trace
            .incoming_edges(outer.to())
            .all(|edge| cache.contains(graph, trace, edge))
    {
        return std::iter::once(outer)
            .chain((source != outer).then_some(source))
            .collect();
    }
    let mut last_visible = None;
    let mut source = None;
    for (index, hop) in trace.predecessors(node).enumerate() {
        if trace
            .incoming_edges(hop.to())
            .all(|edge| edge_length(graph, trace, edge) != 0)
        {
            last_visible = Some(index);
        }
        if matches!(hop.propagation(), PropagationEdge::Invocation(_)) {
            source = Some(index);
        }
    }
    let mut need_first = true;
    let mut need_containment = true;
    trace
        .predecessors(node)
        .enumerate()
        .filter_map(|(index, hop)| {
            let choices = || trace.incoming_edges(hop.to());
            let visible = |edge| edge_length(graph, trace, edge) != 0;
            let contains = |edge| cache.contains(graph, trace, edge);
            let first = need_first && choices().any(visible);
            let containment = need_containment && choices().any(contains);
            let last = last_visible.is_none_or(|last| index >= last) && choices().any(visible);
            if first && choices().all(visible) {
                need_first = false;
            }
            if containment && choices().all(contains) {
                need_containment = false;
            }
            (first || containment || last || source == Some(index)).then_some(hop)
        })
        .collect()
}

/// Mixed paths may contain invisible invocations, transparent bodies, and
/// workspace-to-dependency calls. Keep their display endpoints, the first
/// actionable workspace call, and the invocation used for marker evidence.
fn diagnostic_edges<O, S, T>(
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    edges: impl IntoIterator<Item = TraceEdge>,
    cache: &TraceStepCache<'_>,
) -> Vec<TraceEdge> {
    let (mut first, mut containment, mut source, mut last) = (None, None, None, None);
    for (index, edge) in edges.into_iter().enumerate() {
        if matches!(edge.propagation(), PropagationEdge::Invocation(_)) {
            source = Some((index, edge));
        }
        if edge_length(graph, trace, edge) == 0 {
            continue;
        }
        let indexed = (index, edge);
        first.get_or_insert(indexed);
        if containment.is_none() && cache.contains(graph, trace, edge) {
            containment = Some(indexed);
        }
        last = Some(indexed);
    }
    let mut selected = [first, containment, source, last];
    selected.sort_unstable_by_key(|edge| edge.map(|(index, _)| index));
    let mut result = Vec::with_capacity(4);
    for (_, edge) in selected.into_iter().flatten() {
        if result.last() != Some(&edge) {
            result.push(edge);
        }
    }
    result
}

/// Endpoints are sufficient for a chain of ordinary visible calls in one
/// crate. Macro, transparent, and cross-crate paths use the general projector.
fn compact_endpoints<O, S, T>(
    trace: &EffectTrace<O, S, T>,
    node: TraceNodeId,
) -> Option<(TraceEdge, TraceEdge)> {
    let source = trace.compact_sources.as_ref()?[node.index()]?;
    let outer = *trace.edge(trace.node(node)?.predecessor()?)?;
    Some((outer, *trace.edge(trace.node(source)?.predecessor()?)?))
}

fn project_suffix<O: Clone, S, T>(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    node: TraceNodeId,
    source: Option<crate::trace::InvocationId>,
    detail: PathDetail<'_>,
) -> InterpretedTrace {
    let mut cache = TraceStepCache {
        can_contain: detail.compact,
        ..Default::default()
    };
    let edges = || shortest_predecessors(graph, trace, node, source);
    if detail.compact.is_some() {
        let total: usize = edges().map(|edge| edge_length(graph, trace, edge)).sum();
        let compact = diagnostic_edges(graph, trace, edges(), &cache);
        let mut path = render_trace_edges(artifact, graph, trace, compact, &mut cache);
        path.omitted_steps = total - path.steps.len();
        path
    } else {
        render_trace_edges(artifact, graph, trace, edges(), &mut cache)
    }
}

fn trace_path_cached<O: Clone, S, T>(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    node: TraceNodeId,
    cache: &mut TraceStepCache,
) -> InterpretedTrace {
    render_trace_edges(
        artifact,
        graph,
        trace,
        shortest_predecessors(graph, trace, node, None),
        cache,
    )
}

fn render_trace_edges<O, S, T>(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    trace: &EffectTrace<O, S, T>,
    edges: impl IntoIterator<Item = TraceEdge>,
    cache: &mut TraceStepCache,
) -> InterpretedTrace {
    let mut steps = Vec::new();
    for edge in edges {
        let target = trace
            .node(edge.from())
            .expect("trace source is indexed")
            .function();
        let caller = graph.stable_function(
            trace
                .node(edge.to())
                .expect("trace destination is indexed")
                .function(),
        );
        let stable_target = graph.stable_function(target);
        match edge.propagation() {
            PropagationEdge::Invocation(invocation) => {
                if let Some(source) = graph.source_edge(invocation, target) {
                    let rendered = cache
                        .edges
                        .entry((caller, source.id, stable_target, source.kind))
                        .or_insert_with(|| {
                            let mut path = InterpretedTrace {
                                omitted_steps: 0,
                                witness: None,
                                steps: Vec::new(),
                            };
                            append_call_trace(artifact, caller, source, &mut path);
                            if let Some(last) = path.steps.last_mut() {
                                Arc::make_mut(last).target = Some(stable_target);
                            }
                            path.steps
                        });
                    steps.extend(rendered.iter().cloned());
                }
            }
            PropagationEdge::TransparentBody(transparent) => {
                let source = graph.transparent_source(transparent);
                let rendered = cache
                    .edges
                    .entry((caller, source.id, stable_target, source.kind))
                    .or_insert_with(|| {
                        vec![Arc::new(InterpretedTraceStep {
                            caller,
                            caller_path: display_path(artifact, caller),
                            call: source.id,
                            marker_call: None,
                            kind: InterpretedTraceStepKind::Reachability(source.kind),
                            source_range: source.source_range.clone(),
                            target: Some(stable_target),
                            target_path: Some(display_path(artifact, stable_target)),
                        })]
                    });
                steps.extend(rendered.iter().cloned());
            }
            PropagationEdge::Handoff => unreachable!("handoffs end the path"),
        }
    }
    InterpretedTrace {
        omitted_steps: 0,
        witness: None,
        steps,
    }
}

fn append_call_trace(
    artifact: &ArtifactFacts,
    caller: StableFunctionId,
    edge: &crate::artifact::CallFact,
    trace: &mut InterpretedTrace,
) {
    let mut caller_path = display_path(artifact, caller);
    for frame in &edge.macro_expansions {
        let target_path = format!("macro {}", frame.display_path);
        trace.steps.push(std::sync::Arc::new(InterpretedTraceStep {
            caller,
            caller_path,
            call: edge.id,
            marker_call: None,
            kind: InterpretedTraceStepKind::Reachability(
                crate::artifact::CallKindFact::MacroExpansion,
            ),
            source_range: frame
                .source_range
                .clone()
                .or_else(|| edge.source_range.clone()),
            target: None,
            target_path: Some(target_path.clone()),
        }));
        caller_path = target_path;
    }
    trace.steps.push(std::sync::Arc::new(InterpretedTraceStep {
        caller,
        caller_path,
        call: edge.id,
        marker_call: Some(edge.id),
        kind: InterpretedTraceStepKind::Reachability(edge.kind),
        source_range: if edge.macro_expansions.is_empty() {
            edge.source_range.clone()
        } else {
            edge.expanded_range
                .clone()
                .or_else(|| edge.source_range.clone())
        },
        target: edge.target.function_target().map(|target| target.function),
        target_path: edge
            .target
            .function_target()
            .map(|target| target.display_path.clone())
            .or_else(|| Some(boundary_description(edge))),
    }));
}

fn append_effect_provenance(body: &FunctionFact, fact: &EffectFact, trace: &mut InterpretedTrace) {
    let mut caller_path = body.display_path.clone();
    for frame in &fact.macro_expansions {
        let target_path = format!("macro {}", frame.display_path);
        trace.steps.push(std::sync::Arc::new(InterpretedTraceStep {
            caller: body.function,
            caller_path,
            call: crate::artifact::CallId::new(fact.id.index()),
            marker_call: None,
            kind: InterpretedTraceStepKind::Reachability(
                crate::artifact::CallKindFact::MacroExpansion,
            ),
            source_range: frame
                .source_range
                .clone()
                .or_else(|| fact.source_range.clone()),
            target: None,
            target_path: Some(target_path.clone()),
        }));
        caller_path = target_path;
    }
}

fn effect_caller_path(body: &FunctionFact, fact: &EffectFact) -> String {
    fact.macro_expansions.last().map_or_else(
        || body.display_path.clone(),
        |frame| format!("macro {}", frame.display_path),
    )
}

fn append_effect_operation(body: &FunctionFact, fact: &EffectFact, trace: &mut InterpretedTrace) {
    trace.steps.push(std::sync::Arc::new(InterpretedTraceStep {
        caller: body.function,
        caller_path: effect_caller_path(body, fact),
        call: crate::artifact::CallId::new(fact.id.index()),
        marker_call: None,
        kind: InterpretedTraceStepKind::EffectOperation,
        source_range: fact
            .expanded_range
            .clone()
            .or_else(|| fact.source_range.clone()),
        target: None,
        target_path: Some(fact.kind.as_str().replace('-', " ")),
    }));
}

fn display_path(artifact: &ArtifactFacts, function: StableFunctionId) -> String {
    artifact
        .function_body(function)
        .map_or_else(|| format!("{function:?}"), |body| body.display_path.clone())
}

fn effect_fact(
    artifact: &ArtifactFacts,
    owner: StableFunctionId,
    effect: EffectId,
) -> Option<(&FunctionFact, &EffectFact)> {
    let body = artifact.function_body(owner)?;
    let fact = body.effects.iter().find(|fact| fact.id == effect)?;
    Some((body, fact))
}

fn boundary_description(edge: &crate::artifact::CallFact) -> String {
    if edge.indirect_kind == Some(crate::artifact::IndirectCallKindFact::FunctionPointer)
        && edge.target.function_target().is_none()
    {
        String::from("indirect call through a function pointer")
    } else {
        match &edge.target {
            CallTargetFact::OpaqueBoundary { description, .. } => description.clone(),
            CallTargetFact::Function(target) => target.display_path.clone(),
        }
    }
}

fn interpreted_callee(target: &FunctionTargetFact) -> InterpretedCallee {
    InterpretedCallee {
        function: Some(target.function),
        path: target.display_path.clone(),
    }
}

#[cfg(test)]
mod tests;

fn configured_body_trust(
    graph: &InvocationGraph,
    namespaces: &DefinitionNamespaceIndex,
    config: &EffectConfig,
    function: FunctionId,
) -> bool {
    crate::effects::provenance::body_context_is_trusted(
        graph,
        function,
        |f| trusted_boundary(graph.stable_function(f), namespaces, config),
        |context| {
            namespaces.iter().any(|(definition, candidates)| {
                definition.stable_crate_id() == context
                    && candidates.iter().any(|path| {
                        !path.contains("::")
                            && config
                                .trusted_boundary_namespaces()
                                .best_match(path)
                                .is_some()
                    })
            })
        },
    )
}
