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

use rustc_data_structures::fingerprint::Fingerprint;
use rustc_data_structures::fx::{FxHashMap, FxHashSet, FxHasher};
use rustc_data_structures::stable_hasher::StableHasher;

use crate::trace::{
    EffectTrace, FunctionId, InvocationId, PathTracking, PropagatedSite, PropagationSites,
    RootRoutes, TraceMode, TraceNodeId,
};

use crate::annotations::{AnnotationIndex, AnnotationWorkspaceIndex};
use crate::artifact::{
    AnnotationFactKind, AnnotationProbingFact, AnnotationRole, AnnotationTargetFact, ArtifactFacts,
    CallFact, CallTargetFact, EffectFact, EffectId, EffectKey, FunctionFact,
    FunctionId as StableFunctionId, FunctionTargetFact, MarkerEvidenceState, StableDefPathHash,
    UnverifiedMarkerProbeReason,
};
use crate::artifact_cache::ArtifactScope;
use crate::compiler::invocations::{
    FunctionLookup, Invocation, InvocationGraph, UnresolvedCallTargetReason,
};
use crate::config::{MarkerProbing, SniffTestConfig};
use crate::contracts::normalize_requirement_name;

use crate::effects::boundaries::EffectBoundaries;
use crate::effects::concrete::{ConcreteSource, probe_concrete_effect_with_filter};
use crate::effects::obligation::{
    ObligationTracker, TrackedEffect, TrackedOrigin, TrackedState, TrackedTermination,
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
    InterpretedCallee, InterpretedFinding, InterpretedFindingKind, InterpretedPath,
    InterpretedSite, InterpretedSiteKind, InterpretedSites, RootInterpretation, TraceId,
    UnresolvedCallCoverage, UnresolvedCallMechanism, UnresolvedCallSite,
};
use crate::source_overrides::ResolvedSourceOverrides;
use crate::workspace::ArtifactAnalysisGraph;

mod markers;
use markers::{collect_marker_claims, marker_ambiguities};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectReportError {
    message: String,
}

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
        None,
        |_| true,
    )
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
    explain: Option<TraceId>,
    usable_span: impl Fn(&crate::artifact::SourceRangeFact) -> bool,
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

    let selected_for = |root: &InterpretationRoot, key: &EffectKey| {
        cli_effects.contains(key)
            || item_effects
                .get(&root.path)
                .is_some_and(|items| items.contains(key))
    };
    let mut graph = InvocationGraph::from_function_lookup_roots(
        artifact,
        &function_lookup,
        &roots.iter().map(|root| root.function).collect::<Vec<_>>(),
        |definition| annotation_index.has_surface_contract(definition),
    )
    .map_err(|error| EffectReportError::new(error.to_string()))?;
    graph.index_local_markers(artifact, local_stable_crate_id, usable_span);
    graph.set_dependencies(&crate_dependencies);
    let root_aliases = roots
        .iter()
        .map(|root| {
            let aliases = graph.function_aliases(root.function).collect::<Vec<_>>();
            if aliases.is_empty() {
                return Err(EffectReportError::new(format!(
                    "report root `{}` is absent from the invocation graph",
                    root.path
                )));
            }
            Ok(aliases)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let effects: Vec<_> = effects
        .iter()
        .filter(|effect| roots.iter().any(|root| selected_for(root, effect.key())))
        .collect();
    let selected_metadata: Vec<_> = effects
        .iter()
        .map(|effect| effect.metadata().clone())
        .collect();
    let annotations = AnnotationIndex::from_workspace_index(
        artifact,
        &graph,
        &annotation_index,
        &selected_metadata,
    )
    .map_err(|error| EffectReportError::new(error.to_string()))?;
    let boundaries: BTreeMap<_, _> = effects
        .iter()
        .map(|effect| {
            (
                effect.key().clone(),
                EffectBoundaries::resolve(artifact, &graph, &namespaces, effect.config()),
            )
        })
        .collect();
    let concrete_effects = effects
        .iter()
        .map(|effect| {
            let concrete = probe_concrete_effect_with_filter(
                artifact,
                &graph,
                &annotations,
                &boundaries[effect.key()],
                effect.as_ref(),
                Some((&source_filter, &source_context)),
            )
            .map_err(|error| EffectReportError::new(error.to_string()))?;
            Ok((effect.key().clone(), concrete))
        })
        .collect::<Result<BTreeMap<_, _>, EffectReportError>>()?;
    let obligations = ObligationTracker::probe_with_filter(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        boundaries.iter().map(|(key, policy)| (key.clone(), policy)),
        Some((&source_filter, &source_context)),
    );
    let tracked_effects = concrete_effects
        .iter()
        .map(|(effect, concrete)| {
            (
                effect.clone(),
                TrackedEffect::new(concrete, &obligations, &boundaries[effect]),
            )
        })
        .collect::<BTreeMap<_, _>>();

    let mut sites = SiteRenderer::default();
    let effect_routes = |effect: &EffectKey| {
        let aliases = roots
            .iter()
            .zip(&root_aliases)
            .filter(|(root, _)| selected_for(root, effect))
            .flat_map(|(_, aliases)| aliases.iter().copied())
            .collect::<Vec<_>>();
        RootRoutes::new(&graph, &aliases)
    };
    let effect_traces = tracked_effects
        .iter()
        .map(|(effect, tracked)| {
            let routes = effect_routes(effect);
            (
                effect.clone(),
                crate::trace::trace_effect(&graph, tracked, effect, &routes),
            )
        })
        .collect::<BTreeMap<_, EffectTrace>>();
    let active_nodes = effect_traces
        .iter()
        .map(|(effect, trace)| {
            (
                effect.clone(),
                ActiveRootNodeIndex::new(trace, graph.function_count()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let undocumented_calls = effect_traces
        .iter()
        .map(|(effect, trace)| {
            let candidates = justified_undocumented_calls(
                &graph,
                &annotations,
                effect,
                &concrete_effects[effect],
                trace,
            );
            (effect.clone(), candidates)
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
            &annotations,
            &concrete_effects,
            &effect_traces,
            &ambiguity_effects,
        )
    };
    roots
        .iter()
        .cloned()
        .zip(&root_aliases)
        .map(|(root, root_functions)| {
            let effects: Vec<_> = effects
                .iter()
                .copied()
                .filter(|effect| selected_for(&root, effect.key()))
                .collect();
            let selected_metadata: Vec<_> = effects
                .iter()
                .map(|effect| effect.metadata().clone())
                .collect();
            let mut findings = Vec::new();
            let mut explained = BTreeMap::<EffectKey, ExplainedOrigins>::new();
            for root_function in root_functions.iter().copied() {
                let mut obligation_findings = Vec::new();
                for (effect, tracked) in &tracked_effects {
                    if selected_for(&root, effect) {
                        let trace = &effect_traces[effect];
                        let metadata = selected_metadata
                            .iter()
                            .find(|metadata| &metadata.key == effect)
                            .expect("every probed effect has selected metadata");
                        let projected = active_node_findings(
                            artifact,
                            &graph,
                            &annotations,
                            metadata,
                            tracked,
                            trace,
                            active_nodes[effect].nodes(root_function),
                            &root,
                            marker_probing,
                            local_stable_crate_id,
                            dependencies,
                            explain,
                            &mut sites,
                        );
                        if !projected.explained.is_empty() {
                            let origins = explained.entry(effect.clone()).or_default();
                            origins.origins.extend(projected.explained);
                            origins.roots.insert(root_function);
                        }
                        findings.extend(projected.concrete);
                        obligation_findings.extend(projected.obligations);
                        findings.extend(justified_undocumented_invocation_findings(
                            artifact,
                            &graph,
                            metadata,
                            tracked.boundaries(),
                            &undocumented_calls[effect],
                            root_function,
                            &mut sites,
                        ));
                    }
                }
                for domain in &effects {
                    let effect = domain.key();
                    let policy = &boundaries[effect];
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
                        policy,
                        &source_filter,
                        &source_context,
                        &mut sites,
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
                        &mut sites,
                    ));
                }
                findings.extend(obligation_findings);
            }
            // A source definition can have both generic and monomorphized graph
            // identities. Their root call sites are distinct, but they
            // still describe one source-level finding when their projected path
            // and state are identical.
            let unique = deduplicate_source_findings(findings);
            if let Some(id) = explain {
                let mut selected = unique
                    .into_iter()
                    .filter(|finding| finding.trace_id == Some(id))
                    .take(1)
                    .collect::<Vec<_>>();
                if let Some(finding) = selected.first_mut() {
                    for (effect, origins) in &explained {
                        let metadata = selected_metadata
                            .iter()
                            .find(|metadata| &metadata.key == effect)
                            .expect("every explained effect has selected metadata");
                        finding.paths.extend(execution_paths(
                            artifact,
                            &graph,
                            &annotations,
                            metadata,
                            &tracked_effects[effect],
                            &effect_routes(effect),
                            origins,
                            &root,
                            marker_probing,
                            local_stable_crate_id,
                            dependencies,
                            id,
                            &mut sites,
                        ));
                    }
                }
                return Ok(RootInterpretation {
                    root,
                    findings: selected,
                    completeness: EffectCompleteness {
                        effects: BTreeMap::new(),
                    },
                });
            }
            let completeness_by_effect = effects
                .iter()
                .map(|effect| {
                    let reasons = missing_body_reasons(
                        artifact,
                        &graph,
                        &boundaries[effect.key()],
                        dependencies,
                        local_stable_crate_id,
                        root_functions,
                        pass_registry.requires_defining_body(effect.key()),
                        &mut sites,
                    );
                    (
                        effect.key().clone(),
                        DomainCompleteness {
                            complete: reasons.is_empty(),
                            reasons,
                        },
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

enum RouteAttribution<Trust> {
    Definition(Trust),
    Coverage(Trust),
}

impl<Trust: Fn(FunctionId) -> bool> RouteAttribution<Trust> {
    fn seed(&self, graph: &InvocationGraph, origin: FunctionId) -> EffectProvenance {
        match self {
            Self::Definition(_) => EffectProvenance::new(graph, origin),
            Self::Coverage(_) => EffectProvenance::for_body_context(graph, origin),
        }
    }

    fn enter_caller(
        &self,
        provenance: &mut EffectProvenance,
        graph: &InvocationGraph,
        function: FunctionId,
        edge: InvocationId,
    ) {
        match self {
            Self::Definition(trusted) => {
                provenance.enter_caller(graph, function, edge, trusted(function));
            }
            Self::Coverage(trusted) => {
                provenance.enter_coverage(graph, function, trusted(function));
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "route and diagnostic site policies are independent inputs"
)]
fn audited_path_from_root(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    root: FunctionId,
    target: FunctionId,
    is_opaque: impl Fn(FunctionId, &EffectProvenance) -> bool,
    attribution: &RouteAttribution<impl Fn(FunctionId) -> bool>,
    is_ignored_invocation: impl Fn(crate::trace::InvocationId) -> bool,
    renderer: &mut SiteRenderer,
) -> Option<AuditedRoute> {
    path_from_root_until(
        artifact,
        graph,
        root,
        target,
        attribution.seed(graph, target),
        is_opaque,
        attribution,
        is_ignored_invocation,
        renderer,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "route and diagnostic site policies are independent inputs"
)]
fn path_from_root_until(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    root: FunctionId,
    target: FunctionId,
    provenance: EffectProvenance,
    is_opaque: impl Fn(FunctionId, &EffectProvenance) -> bool,
    attribution: &RouteAttribution<impl Fn(FunctionId) -> bool>,
    is_ignored_invocation: impl Fn(crate::trace::InvocationId) -> bool,
    renderer: &mut SiteRenderer,
) -> Option<AuditedRoute> {
    audited_routes(
        artifact,
        graph,
        root,
        target,
        provenance,
        is_opaque,
        attribution,
        is_ignored_invocation,
        renderer,
        false,
    )
    .into_iter()
    .next()
}

#[allow(
    clippy::too_many_arguments,
    reason = "route audit joins boundary and site policies"
)]
fn audited_routes(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    root: FunctionId,
    target: FunctionId,
    provenance: EffectProvenance,
    is_opaque: impl Fn(FunctionId, &EffectProvenance) -> bool,
    attribution: &RouteAttribution<impl Fn(FunctionId) -> bool>,
    is_ignored_invocation: impl Fn(crate::trace::InvocationId) -> bool,
    renderer: &mut SiteRenderer,
    collect_all: bool,
) -> Vec<AuditedRoute> {
    let mut queue =
        std::collections::VecDeque::from([(target, PropagationSites::default(), 0, provenance)]);
    let mut visited = rustc_data_structures::fx::FxHashSet::default();
    let mut results = Vec::new();
    while let Some((function, mut sites, distance, provenance)) = queue.pop_front() {
        if function != root {
            sites.sink = None;
        }
        let identity = if collect_all {
            sites
        } else {
            PropagationSites::default()
        };
        if !visited.insert((function, provenance.clone(), identity))
            || is_opaque(function, &provenance)
        {
            continue;
        }
        if function == root {
            results.push(AuditedRoute {
                sites: renderer.project(artifact, graph, sites),
                distance,
            });
            if !collect_all {
                break;
            }
            continue;
        }
        for &edge in graph.incoming_invocations(function) {
            let parent = graph.caller(edge);
            let mut next = provenance.clone();
            if is_ignored_invocation(edge) {
                continue;
            }
            next.cross_invocation(graph, edge);
            attribution.enter_caller(&mut next, graph, parent, edge);
            let mut next_sites = sites;
            let mut next_distance = distance;
            let hop = PropagatedSite {
                edge,
                target: function,
            };
            if let Some(site) = renderer.render(artifact, graph, hop) {
                next_distance += site.visible_steps;
                next_sites.sink = Some(hop);
            }
            queue.push_back((parent, next_sites, next_distance, next));
        }
    }
    results
}

#[derive(Clone, Default)]
struct AuditedRoute {
    sites: InterpretedSites,
    distance: usize,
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
        finding.sites.justification.hash(state);
        finding.marker_evidence.hash(state);
        finding.missing_requirements.hash(state);
        finding.requirements.hash(state);
        finding.contract_source_range.hash(state);
        for site in [&finding.sites.sink, &finding.sites.source] {
            site.as_ref()
                .map(|site| {
                    let presenter = match site.presenting_macro() {
                        Some(name) => SitePresenter::Macro(name),
                        None => SitePresenter::Function(site.caller.def_path_hash),
                    };
                    (presenter, site.kind, &site.source_range)
                })
                .hash(state);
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
        && left.sites.justification == right.sites.justification
        && left.marker_evidence == right.marker_evidence
        && left.missing_requirements == right.missing_requirements
        && left.requirements == right.requirements
        && left.contract_source_range == right.contract_source_range
        && same_site(left.sites.sink.as_deref(), right.sites.sink.as_deref())
        && same_site(left.sites.source.as_deref(), right.sites.source.as_deref())
}

/// Who a site is presented in: a macro definition shared by every expansion,
/// or the calling function.
#[derive(Hash)]
enum SitePresenter<'a> {
    Macro(&'a str),
    Function(StableDefPathHash),
}

/// A site presented at a macro definition is identified by what is presented,
/// whichever function holds the expansion. Otherwise distinct calls in one
/// body stay apart while instance aliases of one call merge.
fn same_site(left: Option<&InterpretedSite>, right: Option<&InterpretedSite>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            let same_presenter = left.presenting_macro().is_some()
                || (left.caller.def_path_hash == right.caller.def_path_hash
                    && (left.caller != right.caller || left.call == right.call));
            same_presenter
                && left.caller_path == right.caller_path
                && left.kind == right.kind
                && left.source_range == right.source_range
                && left.target.map(|target| target.def_path_hash)
                    == right.target.map(|target| target.def_path_hash)
                && left.target_path == right.target_path
        }
        (None, None) => true,
        _ => false,
    }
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
    /// Origins of the nodes whose findings carry the explained trace ID.
    explained: Vec<TrackedOrigin>,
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
    trace: &EffectTrace,
    active_nodes: &[TraceNodeId],
    root: &InterpretationRoot,
    marker_probing: AnnotationProbingFact,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
    explain: Option<TraceId>,
    renderer: &mut SiteRenderer,
) -> ActiveNodeFindings {
    let mut findings = ActiveNodeFindings {
        concrete: Vec::new(),
        obligations: Vec::new(),
        explained: Vec::new(),
    };
    for &node in active_nodes {
        let Some(trace_node) = trace.node(node) else {
            continue;
        };
        let (concrete, obligations) = (findings.concrete.len(), findings.obligations.len());
        match trace_node.origin() {
            TrackedOrigin::Concrete(_) => findings.concrete.extend(concrete_node_finding(
                artifact,
                graph,
                annotations,
                metadata,
                tracked.concrete(),
                trace,
                node,
                marker_probing,
                renderer,
            )),
            TrackedOrigin::DocumentedInvocation { .. } => findings.obligations.extend(
                obligation_node_findings(
                    artifact,
                    graph,
                    annotations,
                    tracked,
                    metadata,
                    trace,
                    node,
                    root,
                    marker_probing,
                    renderer,
                )
                .into_iter()
                .flatten(),
            ),
        }
        let mut matched = false;
        for finding in findings.concrete[concrete..]
            .iter_mut()
            .chain(&mut findings.obligations[obligations..])
        {
            if source_is_auditable(finding, local_stable_crate_id, dependencies) {
                finding.sites.justification = None;
            }
            assign_trace_id(root, finding);
            matched |= explain.is_some() && finding.trace_id == explain;
        }
        if matched {
            findings.explained.push(*trace_node.origin());
        }
    }
    findings
}

/// An external source with verified marker evidence already identifies where to
/// audit, so a local justification site is neither shown nor part of the
/// finding's identity: paths that differ only in that site are one finding.
fn source_is_auditable(
    finding: &InterpretedFinding,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
) -> bool {
    let owner = finding.function.def_path_hash.stable_crate_id();
    let workspace = owner == local_stable_crate_id
        || dependencies
            .artifact_info_by_stable_crate_id(owner)
            .is_some_and(|artifact| artifact.scope == ArtifactScope::Workspace);
    !workspace
        && matches!(
            finding.marker_evidence,
            Some(MarkerEvidenceState::Present | MarkerEvidenceState::VerifiedAbsent)
        )
}

/// A call or operation appears once per visible frame: the macro invocation
/// in the caller, then the expanded site it reaches.
fn push_site_steps(
    steps: &mut Vec<Arc<InterpretedSite>>,
    sink: &Arc<InterpretedSite>,
    source: &Arc<InterpretedSite>,
) {
    steps.push(Arc::clone(sink));
    if !Arc::ptr_eq(sink, source) {
        steps.push(Arc::clone(source));
    }
}

/// Sink and source sites of a concrete origin, including its macro frame.
fn concrete_origin_sites(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    origin: TrackedOrigin,
) -> Option<InterpretedSites> {
    let mut sites = InterpretedSites::default();
    match origin {
        TrackedOrigin::Concrete(ConcreteSource::Effect { owner, effect }) => {
            let (body, fact) = effect_fact(artifact, owner, effect)?;
            set_effect_source(body, fact, &mut sites);
        }
        TrackedOrigin::Concrete(ConcreteSource::Invocation { invocation }) => {
            let edge = tracked.concrete().invocation_source(invocation)?;
            let owner = graph.stable_function(graph.invocation(invocation).caller());
            set_call_source(artifact, owner, edge, &mut sites);
        }
        TrackedOrigin::DocumentedInvocation { .. } => return None,
    }
    Some(sites)
}

/// Origins whose findings carry the explained trace ID, and the root aliases
/// where those findings were reported.
#[derive(Default)]
struct ExplainedOrigins {
    origins: FxHashSet<TrackedOrigin>,
    roots: BTreeSet<FunctionId>,
}

/// Identify a traced finding by its report root and the same fields that
/// decide source-finding deduplication, so merged findings share one ID.
fn assign_trace_id(root: &InterpretationRoot, finding: &mut InterpretedFinding) {
    if !matches!(
        finding.kind,
        InterpretedFindingKind::Operation { .. }
            | InterpretedFindingKind::Invocation { .. }
            | InterpretedFindingKind::UndocumentedInvocation { .. }
            | InterpretedFindingKind::DocumentedObligation
    ) {
        return;
    }
    let mut hasher = StableHasher::new();
    root.path.hash(&mut hasher);
    SourceFindingFingerprint(finding).hash(&mut hasher);
    let (hash, _) = hasher.finish::<Fingerprint>().split();
    finding.trace_id = Some(TraceId::from_hash(hash.as_u64()));
}

/// Re-trace the explained origins keeping every simple execution path, and
/// render each root arrival whose finding carries `id`.
#[allow(clippy::too_many_arguments, reason = "report inputs remain explicit")]
fn execution_paths(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    metadata: &EffectMetadata,
    tracked: &TrackedEffect<'_, '_, crate::effects::concrete::ConcreteEffect<'_>>,
    routes: &RootRoutes<'_>,
    explained: &ExplainedOrigins,
    root: &InterpretationRoot,
    marker_probing: AnnotationProbingFact,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
    id: TraceId,
    renderer: &mut SiteRenderer,
) -> Vec<InterpretedPath> {
    let trace = crate::trace::trace_effect_with(
        graph,
        tracked,
        &metadata.key,
        routes,
        TraceMode {
            paths: PathTracking::Explain,
            origins: Some(&explained.origins),
        },
    );
    let arrivals = ActiveRootNodeIndex::new(&trace, graph.function_count());
    let mut paths = Vec::new();
    for &root_function in &explained.roots {
        for &node in arrivals.nodes(root_function) {
            let projected = active_node_findings(
                artifact,
                graph,
                annotations,
                metadata,
                tracked,
                &trace,
                &[node],
                root,
                marker_probing,
                local_stable_crate_id,
                dependencies,
                Some(id),
                renderer,
            );
            if projected.explained.is_empty() {
                continue;
            }
            let Some(finding) = projected
                .concrete
                .iter()
                .chain(&projected.obligations)
                .find(|finding| finding.trace_id == Some(id))
            else {
                continue;
            };
            let mut steps = Vec::new();
            for hop in trace.path(node) {
                if let Some(site) = renderer.render(artifact, graph, hop) {
                    push_site_steps(&mut steps, &site.sink, &site.source);
                }
            }
            let origin = trace.node(node).map(|node| *node.origin());
            match origin.and_then(|origin| concrete_origin_sites(artifact, graph, tracked, origin))
            {
                Some(origin) => {
                    if let (Some(sink), Some(source)) = (&origin.sink, &origin.source) {
                        push_site_steps(&mut steps, sink, source);
                    }
                }
                None => steps.extend(finding.sites.source.clone()),
            }
            paths.push(InterpretedPath { steps });
        }
    }
    paths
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
    trace: &EffectTrace,
    node: TraceNodeId,
    marker_probing: AnnotationProbingFact,
    renderer: &mut SiteRenderer,
) -> Option<InterpretedFinding> {
    let effect_key = &metadata.key;
    let trace_node = trace.node(node)?;
    let TrackedOrigin::Concrete(origin) = *trace_node.origin() else {
        return None;
    };
    let mut sites = renderer.project(artifact, graph, trace_node.sites);
    match origin {
        ConcreteSource::Effect { owner, effect } => {
            let (body, fact) = effect_fact(artifact, owner, effect)?;
            if &fact.effect != effect_key {
                return None;
            }
            set_effect_source(body, fact, &mut sites);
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
                sites,
                missing_requirements: Vec::new(),
                requirements: Vec::new(),
                trace_id: None,
                paths: Vec::new(),
            })
        }
        ConcreteSource::Invocation { invocation } => {
            let edge = concrete.invocation_source(invocation)?;
            if invocation_source_has_contract(graph, annotations, edge, effect_key) {
                return None;
            }
            let invocation_effect = edge
                .invocation_effects
                .iter()
                .find(|fact| &fact.effect == effect_key)?;
            let operation = invocation_effect.kind.clone();
            let missing_required_documentation = invocation_effect.requires_documented_obligation
                && edge.target.function_target().is_some();
            let owner = graph.stable_function(graph.invocation(invocation).caller());
            let body = artifact.function_body(owner)?;
            set_call_source(artifact, owner, edge, &mut sites);
            if missing_required_documentation {
                return undocumented_invocation_finding(
                    artifact, graph, metadata, edge, invocation, sites,
                );
            }
            Some(InterpretedFinding {
                effect: metadata.clone(),
                kind: InterpretedFindingKind::Invocation { operation },
                function: owner,
                function_path: body.display_path.clone(),
                callee: edge
                    .target
                    .function_target()
                    .map(interpreted_callee)
                    .or_else(|| {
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
                    edge.id,
                    AnnotationFactKind::new(effect_key.clone(), AnnotationRole::Justification),
                    marker_probing,
                )),
                sites,
                missing_requirements: Vec::new(),
                requirements: Vec::new(),
                trace_id: None,
                paths: Vec::new(),
            })
        }
    }
}

struct JustifiedUndocumentedCall<'a> {
    invocation: InvocationId,
    source: &'a CallFact,
    justification_owner: Option<FunctionId>,
}

fn justified_undocumented_calls<'a>(
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    effect: &EffectKey,
    concrete: &'a crate::effects::concrete::ConcreteEffect<'_>,
    trace: &EffectTrace,
) -> Vec<JustifiedUndocumentedCall<'a>> {
    let mut sources = FxHashMap::default();
    let mut candidates = Vec::new();
    for handled in trace.handled() {
        let (
            TrackedOrigin::Concrete(ConcreteSource::Invocation { invocation }),
            TrackedTermination::Justification(_),
        ) = (handled.origin(), handled.termination())
        else {
            continue;
        };
        let Some(source) = *sources.entry(*invocation).or_insert_with(|| {
            let source = concrete.invocation_source(*invocation)?;
            let fact = source
                .invocation_effects
                .iter()
                .find(|fact| &fact.effect == effect)?;
            (fact.requires_documented_obligation
                && source.target.function_target().is_some()
                && !invocation_source_has_contract(graph, annotations, source, effect))
            .then_some(source)
        }) else {
            continue;
        };
        let justification_owner = match handled.site() {
            crate::trace::TerminationSite::Invocation { invocation, .. } => {
                Some(graph.caller(*invocation))
            }
            _ => None,
        };
        candidates.push(JustifiedUndocumentedCall {
            invocation: *invocation,
            source,
            justification_owner,
        });
    }
    candidates
}

fn justified_undocumented_invocation_findings(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    metadata: &EffectMetadata,
    policy: &EffectBoundaries,
    candidates: &[JustifiedUndocumentedCall<'_>],
    root_function: FunctionId,
    renderer: &mut SiteRenderer,
) -> Vec<InterpretedFinding> {
    let mut findings = Vec::new();
    let mut seen_sources = BTreeSet::new();
    for candidate in candidates {
        let JustifiedUndocumentedCall {
            invocation,
            source,
            justification_owner,
        } = *candidate;
        if seen_sources.contains(&invocation) {
            continue;
        }
        // A justification reached through a sibling root is evidence only
        // for roots that can reach the call carrying that justification.
        if let Some(justified) = justification_owner
            && audited_path_from_root(
                artifact,
                graph,
                root_function,
                justified,
                |function, path| policy.is_opaque_on_path(graph, function, path),
                &RouteAttribution::Definition(|function| policy.is_trusted_function(function)),
                |candidate| policy.is_ignored_invocation(candidate),
                renderer,
            )
            .is_none()
        {
            continue;
        }
        seen_sources.insert(invocation);
        let owner = graph.invocation(invocation).caller();
        let attribution =
            RouteAttribution::Definition(|function| policy.is_trusted_function(function));
        for mut route in audited_routes(
            artifact,
            graph,
            root_function,
            owner,
            attribution.seed(graph, owner),
            |function, provenance| policy.is_opaque_on_path(graph, function, provenance),
            &attribution,
            |candidate| policy.is_ignored_invocation(candidate),
            renderer,
            true,
        ) {
            set_call_source(
                artifact,
                graph.stable_function(owner),
                source,
                &mut route.sites,
            );
            findings.extend(undocumented_invocation_finding(
                artifact,
                graph,
                metadata,
                source,
                invocation,
                route.sites,
            ));
        }
    }
    findings
}

fn undocumented_invocation_finding(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    metadata: &EffectMetadata,
    edge: &CallFact,
    invocation: crate::trace::InvocationId,
    sites: InterpretedSites,
) -> Option<InterpretedFinding> {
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
        callee: edge.target.function_target().map(interpreted_callee),
        source_range: edge.source_range.clone(),
        contract_source_range: None,
        marker_evidence: None,
        sites,
        missing_requirements: Vec::new(),
        requirements: Vec::new(),
        trace_id: None,
        paths: Vec::new(),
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
    policy: &EffectBoundaries,
    source_filter: &EffectSourceFilter<'_>,
    source_context: &SourceFilterContext<'_>,
    renderer: &mut SiteRenderer,
) -> Vec<InterpretedFinding> {
    graph
        .source_sites()
        .filter(|site| site.iter().any(Invocation::is_unresolved))
        .flat_map(|site| {
            let caller = site[0].caller();
            let partially_resolved = site
                .iter()
                .any(|invocation| invocation.function_targets().next().is_some());
            let owner = graph.stable_function(caller);
            if !source_filter.allows(owner, source_context) {
                return Vec::new();
            }
            let Some(body) = artifact.function_body(owner) else {
                return Vec::new();
            };
            if policy.is_ignored_definition(owner) {
                return Vec::new();
            }
            let attribution =
                RouteAttribution::Coverage(|function| policy.is_trusted_coverage_body(function));
            let base_routes = audited_routes(
                artifact,
                graph,
                root_function,
                caller,
                attribution.seed(graph, caller),
                |function, path: &EffectProvenance| policy.is_opaque_on_path(graph, function, path),
                &attribution,
                |invocation| policy.is_ignored_invocation(invocation),
                renderer,
                true,
            );
            if base_routes.is_empty() {
                return Vec::new();
            }
            let mut seen_surfaces = BTreeSet::new();
            site.iter()
                .filter(|invocation| !policy.is_ignored_invocation(invocation.id()))
                .map(Invocation::edge)
                .filter_map(|edge| unresolved_source_reason(edge).map(|reason| (edge, reason)))
                .filter_map(|(edge, reason)| {
                    if reason == UnresolvedCallTargetReason::UnavailableBody
                        || unresolved_source_is_covered(edge, annotations, &metadata.key, policy)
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
                .flat_map(|(edge, site)| {
                    base_routes
                        .iter()
                        .map(move |route| (edge, site, &route.sites))
                })
                .map(|(edge, site, base_sites)| {
                    let mut sites = base_sites.clone();
                    set_call_source(artifact, owner, edge, &mut sites);
                    InterpretedFinding {
                        effect: metadata.clone(),
                        kind: InterpretedFindingKind::UnresolvedCallTarget { site },
                        function: owner,
                        function_path: body.display_path.clone(),
                        callee: invocation_surface(edge).map(interpreted_callee),
                        source_range: edge.source_range.clone(),
                        contract_source_range: None,
                        marker_evidence: None,
                        sites,
                        missing_requirements: Vec::new(),
                        requirements: Vec::new(),
                        trace_id: None,
                        paths: Vec::new(),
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
    policy: &EffectBoundaries,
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

    policy.is_ignored_definition(declaration.function)
        || policy.is_trusted_definition(declaration.function)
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
fn obligation_node_findings<C>(
    artifact: &ArtifactFacts,
    graph: &InvocationGraph,
    annotations: &AnnotationIndex,
    tracked: &TrackedEffect<'_, '_, C>,
    metadata: &EffectMetadata,
    trace: &EffectTrace,
    node: TraceNodeId,
    root: &InterpretationRoot,
    marker_probing: AnnotationProbingFact,
    renderer: &mut SiteRenderer,
) -> Option<Vec<InterpretedFinding>> {
    let trace_node = trace.node(node)?;
    let state = trace_node.state();
    let contract = tracked.obligations().contract(state.contract()?)?;
    let annotation = annotations.contract(contract.id().annotation())?;
    let mut sites = renderer.project(artifact, graph, trace_node.sites);
    let origin = trace_node.sites.source?;
    let invocation = graph.invocation(origin.edge);
    let supplier = state.provenance().supplier_site();
    let evidence_site = supplier.unwrap_or(origin.edge);
    if !tracked
        .obligations()
        .caller_selected(graph.caller(evidence_site))
    {
        return None;
    }
    if let Some(source) = sites.source.as_mut()
        && invocation.provenance().shim.is_some()
        && invocation.provenance().callback.is_some()
    {
        if let Some(edge) = supplier {
            let target = graph.invocation(edge).function_targets().next()?;
            let provider = renderer.render(artifact, graph, PropagatedSite { edge, target })?;
            let mut attributed_source = Arc::clone(&provider.source);
            let site = Arc::make_mut(&mut attributed_source);
            site.target = source.target;
            site.target_path.clone_from(&source.target_path);
            site.kind = InterpretedSiteKind::CallbackSupplier;
            *source = attributed_source;
        } else {
            Arc::make_mut(source).kind = InterpretedSiteKind::UnresolvedCallbackSupplier;
        }
    }
    let marker_evidence = obligation_marker_evidence(
        artifact,
        graph,
        Some(evidence_site),
        [graph.invocation(evidence_site).edge().id],
        AnnotationFactKind::new(metadata.key.clone(), AnnotationRole::Justification),
        marker_probing,
    );
    Some(obligation_site_findings(
        artifact,
        metadata,
        root,
        state,
        annotation,
        sites,
        marker_evidence,
    ))
}

fn obligation_site_findings(
    artifact: &ArtifactFacts,
    metadata: &EffectMetadata,
    root: &InterpretationRoot,
    state: &TrackedState,
    annotation: &crate::annotations::FunctionContractAnnotation,
    sites: InterpretedSites,
    marker_evidence: Option<MarkerEvidenceState>,
) -> Vec<InterpretedFinding> {
    let missing_requirements = state
        .remaining()
        .filter_map(|index| annotation.requirements().get(index).cloned())
        .collect::<Vec<_>>();
    let requirements = annotation.requirements().to_vec();
    let target_function = sites
        .source
        .as_ref()
        .and_then(|step| step.target)
        .unwrap_or(annotation.owner());
    let target_path = sites
        .source
        .as_ref()
        .and_then(|step| step.target_path.clone())
        .or_else(|| {
            function_presentation(artifact, annotation.owner())
                .map(|presentation| presentation.path.to_owned())
        })
        .unwrap_or_else(|| format!("{:?}", annotation.owner()));
    let (function, function_path, source_range) =
        sites
            .source
            .as_ref()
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
        sites,
        missing_requirements,
        requirements,
        trace_id: None,
        paths: Vec::new(),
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
    edge: &CallFact,
    effect: &EffectKey,
) -> bool {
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
    fn new(trace: &EffectTrace, function_count: usize) -> Self {
        let mut by_function = vec![Vec::new(); function_count];
        for (_, id) in trace.escaped() {
            let node = &trace.nodes[id.index()];
            by_function[node.function().index()].push(id);
        }
        Self { by_function }
    }

    fn nodes(&self, function: crate::trace::FunctionId) -> &[TraceNodeId] {
        &self.by_function[function.index()]
    }
}

struct MissingBodyBoundary {
    function: StableFunctionId,
    path: String,
    source_range: Option<crate::artifact::SourceRangeFact>,
    sites: InterpretedSites,
    distance: usize,
}

impl MissingBodyBoundary {
    fn into_reason(self) -> IncompleteReason {
        IncompleteReason::MissingBody {
            function: self.function,
            path: self.path,
            source_range: self.source_range,
            sites: self.sites,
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
    policy: &EffectBoundaries,
    dependencies: &ArtifactAnalysisGraph,
    local_stable_crate_id: u64,
    roots: &[FunctionId],
    requires_defining_body: bool,
    renderer: &mut SiteRenderer,
) -> Vec<IncompleteReason> {
    let is_trusted = |function: FunctionId, path: &EffectProvenance| {
        policy.is_trusted_definition(graph.stable_function(function))
            && path.allows(graph, EvidenceContext::TrustedBoundary { function })
    };
    let mut boundaries = BTreeMap::<StableFunctionId, MissingBodyBoundary>::new();
    for body in graph.included_body_facts(artifact) {
        let Some(caller) = graph.function(body.function) else {
            continue;
        };
        for call in &body.calls {
            if !call.kind.is_invocation() {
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
            if policy.is_trusted_definition(target.function) {
                continue;
            }
            let Some(mut route) = roots
                .iter()
                .copied()
                .filter_map(|root| {
                    let source = graph.function(target.function)?;
                    let mut provenance = EffectProvenance::for_body_context(graph, source);
                    if let Some(invocation) = graph.invocation_for_raw_call(body.function, call.id)
                    {
                        provenance.cross_invocation(graph, invocation);
                    }
                    let is_trusted_body = |function| policy.configured_body_trust(graph, function);
                    provenance.enter_coverage(graph, caller, is_trusted_body(caller));
                    path_from_root_until(
                        artifact,
                        graph,
                        root,
                        caller,
                        provenance,
                        is_trusted,
                        &RouteAttribution::Coverage(is_trusted_body),
                        |_| false,
                        renderer,
                    )
                })
                .min_by_key(|route| route.distance)
            else {
                continue;
            };
            set_call_source(artifact, body.function, call, &mut route.sites);
            let candidate = MissingBodyBoundary {
                function: target.function,
                path: target.display_path.clone(),
                source_range: route
                    .sites
                    .source
                    .as_ref()
                    .and_then(|site| site.source_range.clone()),
                sites: route.sites,
                distance: route.distance + call.macro_expansions.len() + 1,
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
        .distance
        .cmp(&current.distance)
        .then_with(|| candidate.path.cmp(&current.path))
        .is_lt()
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

#[derive(Clone)]
struct SitePresentation {
    sink: Arc<InterpretedSite>,
    source: Arc<InterpretedSite>,
    visible_steps: usize,
}

#[derive(Default)]
struct SiteRenderer {
    sites: FxHashMap<PropagatedSite, Option<SitePresentation>>,
}

impl SiteRenderer {
    fn render(
        &mut self,
        artifact: &ArtifactFacts,
        graph: &InvocationGraph,
        site: PropagatedSite,
    ) -> Option<&SitePresentation> {
        self.sites
            .entry(site)
            .or_insert_with(|| {
                let target = graph.stable_function(site.target);
                let invocation = site.edge;
                let edge = graph.invocation(invocation).edge();
                let caller = graph.stable_function(graph.caller(invocation));
                let mut presentation = render_call_site(artifact, caller, edge);
                Arc::make_mut(&mut presentation.source).target = Some(target);
                if edge.macro_expansions.is_empty() {
                    presentation.sink = Arc::clone(&presentation.source);
                }
                Some(presentation)
            })
            .as_ref()
    }

    fn project(
        &mut self,
        artifact: &ArtifactFacts,
        graph: &InvocationGraph,
        sites: PropagationSites,
    ) -> InterpretedSites {
        InterpretedSites {
            justification: sites
                .justification
                .and_then(|site| graph.local_marker_range(site))
                .cloned(),
            sink: sites.sink.and_then(|site| {
                self.render(artifact, graph, site)
                    .map(|site| Arc::clone(&site.sink))
            }),
            source: sites.source.and_then(|site| {
                self.render(artifact, graph, site)
                    .map(|site| Arc::clone(&site.source))
            }),
        }
    }
}

fn set_call_source(
    artifact: &ArtifactFacts,
    caller: StableFunctionId,
    edge: &crate::artifact::CallFact,
    sites: &mut InterpretedSites,
) {
    let site = render_call_site(artifact, caller, edge);
    sites.sink.get_or_insert(site.sink);
    sites.source = Some(site.source);
}

fn render_call_site(
    artifact: &ArtifactFacts,
    caller: StableFunctionId,
    edge: &crate::artifact::CallFact,
) -> SitePresentation {
    let caller_path = display_path(artifact, caller);
    let macro_path = edge
        .macro_expansions
        .last()
        .map(|frame| format!("macro {}", frame.display_path));
    let source = Arc::new(InterpretedSite {
        caller,
        caller_path: macro_path.unwrap_or_else(|| caller_path.clone()),
        call: edge.id,
        kind: InterpretedSiteKind::Reachability(edge.kind),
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
    });
    let sink = edge.macro_expansions.first().map_or_else(
        || Arc::clone(&source),
        |frame| {
            macro_site(
                caller,
                caller_path,
                edge.id,
                &frame.display_path,
                frame
                    .source_range
                    .clone()
                    .or_else(|| edge.source_range.clone()),
            )
        },
    );
    SitePresentation {
        sink,
        source,
        visible_steps: edge.macro_expansions.len() + 1,
    }
}

fn macro_site(
    caller: StableFunctionId,
    caller_path: String,
    call: crate::artifact::CallId,
    macro_path: &str,
    source_range: Option<crate::artifact::SourceRangeFact>,
) -> Arc<InterpretedSite> {
    Arc::new(InterpretedSite {
        caller,
        caller_path,
        call,
        kind: InterpretedSiteKind::Reachability(crate::artifact::CallKindFact::MacroExpansion),
        source_range,
        target: None,
        target_path: Some(format!("macro {macro_path}")),
    })
}

fn set_effect_source(body: &FunctionFact, fact: &EffectFact, sites: &mut InterpretedSites) {
    let call = crate::artifact::CallId::new(fact.id.index());
    let source = Arc::new(InterpretedSite {
        caller: body.function,
        caller_path: fact.macro_expansions.last().map_or_else(
            || body.display_path.clone(),
            |frame| format!("macro {}", frame.display_path),
        ),
        call,
        kind: InterpretedSiteKind::EffectOperation,
        source_range: fact
            .expanded_range
            .clone()
            .or_else(|| fact.source_range.clone()),
        target: None,
        target_path: Some(fact.kind.as_str().replace('-', " ")),
    });
    sites.sink.get_or_insert_with(|| {
        fact.macro_expansions.first().map_or_else(
            || Arc::clone(&source),
            |frame| {
                macro_site(
                    body.function,
                    body.display_path.clone(),
                    call,
                    &frame.display_path,
                    frame
                        .source_range
                        .clone()
                        .or_else(|| fact.source_range.clone()),
                )
            },
        )
    });
    sites.source = Some(source);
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
