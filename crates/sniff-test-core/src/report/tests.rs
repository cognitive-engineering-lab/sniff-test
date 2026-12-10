use super::ReportEffect;
use super::{
    Panic, Safety, annotation_probing_fact, effect_marker_evidence, invocation_source_has_contract,
    obligation_marker_evidence, raw_call_marker_evidence, same_source_finding, source_is_auditable,
    trace_workspace,
};
use crate::annotations::AnnotationIndex;
use crate::artifact::{
    AnnotationFact, AnnotationFactKind, AnnotationProbingFact, AnnotationRole,
    AnnotationSatisfactionFact, AnnotationTargetFact, ArtifactFacts, CallFact, CallId,
    CallKindFact, CallSiteId, CallTargetFact, ContractFact, EffectContractFact, EffectFact,
    EffectGroupId, EffectId, EffectKey, EffectKind, FunctionAttributesFact, FunctionContractsFact,
    FunctionFact, FunctionFactProvenance, FunctionId, FunctionTargetFact, IndirectCallKindFact,
    InvocationEffectFact, MacroExpansionFact, MarkerEvidenceState, MarkerId, OpaqueTargetFact,
    SourceFileFact, SourceFileId, SourceRangeFact, StableDefPathHash, StableInstanceHash,
    UnverifiedMarkerProbeFact, UnverifiedMarkerProbeReason,
};
use crate::artifact_cache::{
    ArtifactAnalysisCache, ArtifactInfo, ArtifactScope, CacheExpectations, RustcArtifactId,
};
use crate::compiler::invocations::InvocationGraph;
use crate::config::{EffectConfig, MarkerProbing, SniffTestConfig};
use crate::effects::concrete::{probe_concrete_effect, probe_concrete_effect_for};
use crate::effects::{EffectMetadata, EffectSpec, annotation_kind, effect};
use crate::report_model::{
    DomainCompleteness, IncompleteReason, InterpretationRoot, InterpretedFinding,
    InterpretedFindingKind, InterpretedSite, InterpretedSiteKind, InterpretedSites,
    RootInterpretation,
};
use crate::report_roots::ReportRootKind;
use crate::workspace::{ArtifactAnalysisGraph, ExternArtifactInput};

struct Allocation;

struct AllocationPass;

impl crate::effects::visit::MirEffectPass for AllocationPass {}

impl EffectSpec for Allocation {
    const EFFECT_NAME: &'static str = "allocation";
    const OBLIGATION: &'static str = "Allocations";
    const JUSTIFICATION: &'static str = "ALLOCATION";

    fn default_config() -> EffectConfig {
        EffectConfig::default()
    }

    fn register_passes(registry: &mut crate::effects::visit::EffectPassRegistry) {
        registry.register_mir_pass::<Self>(Box::new(AllocationPass));
    }
}

struct SourceAllocation;

struct SourceAllocationPass;

impl crate::effects::visit::HirEffectPass for SourceAllocationPass {}

impl EffectSpec for SourceAllocation {
    const EFFECT_NAME: &'static str = "source-allocation";
    const OBLIGATION: &'static str = "Allocations";
    const JUSTIFICATION: &'static str = "ALLOCATION";

    fn default_config() -> EffectConfig {
        EffectConfig::default()
    }

    fn register_passes(registry: &mut crate::effects::visit::EffectPassRegistry) {
        registry.register_hir_pass::<Self>(Box::new(SourceAllocationPass));
    }
}

fn stable_function(index: u64) -> FunctionId {
    let value = format!("{index:016x}{:016x}", index + 100);
    let hash = serde_json::from_str::<StableDefPathHash>(&format!("\"{value}\""))
        .expect("valid stable hash");
    FunctionId::generic(hash)
}

fn graph_for_all_bodies(
    artifact: &ArtifactFacts,
) -> Result<InvocationGraph, crate::compiler::invocations::InvocationGraphError> {
    let roots = artifact
        .functions
        .iter()
        .map(|body| body.function)
        .collect::<Vec<_>>();
    InvocationGraph::from_artifact_roots(artifact, &roots)
}

#[derive(Clone, Copy)]
enum ContractBoundaryScenario {
    Operation,
    JustifiedOperation,
    IgnoredCaller,
    DocumentationOnly,
    CallerContract,
    DocumentationChain,
    DistinctOperations,
    ManyOperations,
    EqualTrust,
    DistinctTrust,
    ContractCycle,
    RecursiveCallers,
}

#[allow(
    clippy::too_many_lines,
    reason = "the fixture graph and both tracing policies are built together"
)]
fn contract_boundary_trace(
    scenario: ContractBoundaryScenario,
) -> (super::EffectTrace, ArtifactFacts) {
    let source_in_callee = matches!(
        scenario,
        ContractBoundaryScenario::EqualTrust | ContractBoundaryScenario::DistinctTrust
    );
    let include_operation = !matches!(
        scenario,
        ContractBoundaryScenario::DocumentationOnly | ContractBoundaryScenario::DocumentationChain
    );
    let justify_source = matches!(scenario, ContractBoundaryScenario::JustifiedOperation);
    let document_caller = matches!(
        scenario,
        ContractBoundaryScenario::CallerContract
            | ContractBoundaryScenario::DocumentationChain
            | ContractBoundaryScenario::ContractCycle
    );
    let shared_crate = matches!(
        scenario,
        ContractBoundaryScenario::EqualTrust | ContractBoundaryScenario::DistinctTrust
    );
    let root = if shared_crate {
        function_in_crate(9_970, 0)
    } else {
        stable_function(9_970)
    };
    let documented = if shared_crate {
        function_in_crate(9_970, 1)
    } else {
        stable_function(9_971)
    };
    let source = if matches!(scenario, ContractBoundaryScenario::ContractCycle) {
        root
    } else if source_in_callee {
        if shared_crate {
            function_in_crate(9_970, 2)
        } else {
            stable_function(9_972)
        }
    } else {
        documented
    };
    let operation = EffectFact {
        marker_anchor_ranges: Vec::new(),
        id: EffectId::new(0),
        effect: ReportEffect::Safety.key(),
        effect_group: None,
        source_range: None,
        expanded_range: None,
        macro_expansions: Vec::new(),
        kind: EffectKind::new("raw-pointer-dereference"),
    };
    let mut source_markers = Vec::new();
    if justify_source {
        source_markers.push(shared_justification_marker(
            1,
            "local-safety",
            annotation_kind::<Safety>(AnnotationRole::Justification),
            AnnotationTargetFact::Effect(EffectId::new(0)),
        ));
    }
    let contract = marker(
        0,
        annotation_kind::<Safety>(AnnotationRole::Contract),
        AnnotationTargetFact::Function(documented),
    );
    let mut functions = vec![body(
        root,
        "sample::root",
        vec![call(0, target(documented, "sample::documented"))],
        Vec::new(),
        if document_caller {
            vec![marker(
                2,
                annotation_kind::<Safety>(AnnotationRole::Contract),
                AnnotationTargetFact::Function(root),
            )]
        } else {
            Vec::new()
        },
        Vec::new(),
    )];
    functions.push(body(
        documented,
        "sample::documented",
        if source_in_callee || matches!(scenario, ContractBoundaryScenario::ContractCycle) {
            vec![call(1, target(source, "sample::source"))]
        } else {
            Vec::new()
        },
        if source_in_callee || !include_operation {
            Vec::new()
        } else if matches!(scenario, ContractBoundaryScenario::ManyOperations) {
            (0..128)
                .map(|id| {
                    let mut operation = operation.clone();
                    operation.id = EffectId::new(id);
                    operation
                })
                .collect()
        } else if matches!(scenario, ContractBoundaryScenario::DistinctOperations) {
            let mut second = operation.clone();
            second.id = EffectId::new(1);
            vec![operation.clone(), second]
        } else {
            vec![operation.clone()]
        },
        if source_in_callee {
            vec![contract]
        } else {
            let mut markers = vec![contract];
            markers.extend(source_markers.clone());
            markers
        },
        Vec::new(),
    ));
    if source_in_callee {
        functions.push(body(
            source,
            "sample::source",
            Vec::new(),
            if include_operation {
                vec![operation.clone()]
            } else {
                Vec::new()
            },
            source_markers,
            Vec::new(),
        ));
    }
    if matches!(scenario, ContractBoundaryScenario::IgnoredCaller) {
        let helper = stable_function(9_972);
        functions[0]
            .calls
            .push(call(1, target(helper, "sample::helper")));
        functions.push(body(
            helper,
            "sample::helper",
            vec![],
            vec![operation.clone()],
            vec![],
            vec![],
        ));
    }
    if matches!(
        scenario,
        ContractBoundaryScenario::EqualTrust | ContractBoundaryScenario::DistinctTrust
    ) {
        let second_source = if matches!(scenario, ContractBoundaryScenario::DistinctTrust) {
            function_in_crate(123, 9_973)
        } else {
            function_in_crate(9_970, 3)
        };
        let entry = if matches!(scenario, ContractBoundaryScenario::EqualTrust) {
            let helper = function_in_crate(9_970, 4);
            functions.push(body(
                helper,
                "sample::helper",
                vec![call(0, target(second_source, "sample::second_source"))],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ));
            helper
        } else {
            second_source
        };
        functions[1]
            .calls
            .push(call(2, target(entry, "sample::second_entry")));
        functions.push(body(
            second_source,
            "sample::second_source",
            Vec::new(),
            vec![operation],
            Vec::new(),
            Vec::new(),
        ));
    }
    if matches!(scenario, ContractBoundaryScenario::RecursiveCallers) {
        let wrapper = stable_function(9_973);
        let peer = stable_function(9_974);
        functions[0].calls[0].target = target(wrapper, "sample::wrapper");
        let mut recursive = call(1, target(wrapper, "sample::wrapper"));
        recursive.call_site = CallSiteId::new(1);
        recursive.callback_boundary = Some(crate::artifact::CallbackBoundary::Unknown);
        let mut to_peer = call(2, target(peer, "sample::peer"));
        to_peer.call_site = CallSiteId::new(2);
        functions.push(body(
            wrapper,
            "sample::wrapper",
            vec![
                call(0, target(documented, "sample::documented")),
                recursive,
                to_peer,
            ],
            vec![],
            vec![],
            vec![],
        ));
        functions.push(body(
            peer,
            "sample::peer",
            vec![call(0, target(wrapper, "sample::wrapper"))],
            vec![],
            vec![],
            vec![],
        ));
    }
    let artifact = ArtifactFacts::new(functions, Vec::new()).expect("valid contract artifact");
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let namespaces = artifact.definition_namespace_index();
    let config = if matches!(scenario, ContractBoundaryScenario::DistinctTrust) {
        crate::config::test_from_manifest_str(
            r#"
            [safety]
            trusted-boundary-namespaces = ["sample::documented"]
            "#,
        )
        .unwrap()
    } else if matches!(scenario, ContractBoundaryScenario::IgnoredCaller) {
        crate::config::test_from_manifest_str("[safety]\nignored-namespaces = [\"sample::root\"]")
            .unwrap()
    } else {
        crate::config::test_config()
    };
    let safety = effect::<Safety>(config.effect("safety"));
    let (concrete, boundaries) = probe_concrete_effect(
        &artifact,
        &graph,
        &annotations,
        &namespaces,
        safety.as_ref(),
    )
    .expect("safety sources");
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(ReportEffect::Safety.key(), &boundaries)],
    );
    let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
    (
        crate::trace::trace_effect(
            &graph,
            &tracked,
            &ReportEffect::Safety.key(),
            &crate::trace::RootRoutes::new(&graph, &[graph.function(root).expect("root function")]),
        ),
        artifact,
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "exercise source filters against the complete invocation path"
)]
fn documented_obligation_source_is_its_first_invocation_caller() {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::effects::source_filter::{EffectSourceFilter, SourceFilterContext};

    let app = stable_function(7_001);
    let middle = stable_function(7_002);
    let other = stable_function(7_003);
    let documented = stable_function(7_004);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                app,
                "app::root",
                vec![
                    call(0, target(middle, "middle::wrapper")),
                    call(1, target(documented, "leaf::documented")),
                ],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                middle,
                "middle::wrapper",
                vec![call(2, target(documented, "leaf::documented"))],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                other,
                "other::root",
                vec![call(3, target(documented, "leaf::documented"))],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                documented,
                "leaf::documented",
                Vec::new(),
                Vec::new(),
                vec![marker(
                    0,
                    annotation_kind::<Safety>(AnnotationRole::Contract),
                    AnnotationTargetFact::Function(documented),
                )],
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("valid cross-crate contract artifact");
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let namespaces = artifact.definition_namespace_index();
    let names = BTreeMap::from([
        (7_001, String::from("app")),
        (7_002, String::from("middle")),
        (7_003, String::from("other")),
        (7_004, String::from("leaf")),
    ]);
    let context = SourceFilterContext {
        reporting_crate_id: 7_001,
        crate_names: &names,
    };
    let routes = crate::trace::RootRoutes::new(
        &graph,
        &[
            graph.function(app).expect("app root"),
            graph.function(other).expect("other root"),
        ],
    );
    let trace_sources = |selection: Option<Vec<String>>, routes: &crate::trace::RootRoutes| {
        let mut config = crate::config::test_config();
        config.analysis.source_crates = selection;
        let filter = EffectSourceFilter::from_config(&config.analysis);
        let safety = effect::<Safety>(config.effect("safety"));
        let (concrete, boundaries) = probe_concrete_effect(
            &artifact,
            &graph,
            &annotations,
            &namespaces,
            safety.as_ref(),
        )
        .expect("safety sources");
        let obligations = super::ObligationTracker::probe_with_filter(
            &graph,
            &annotations,
            config.analysis.effect_doc_matching,
            [(ReportEffect::Safety.key(), &boundaries)],
            Some((&filter, &context)),
        );
        let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
        let trace =
            crate::trace::trace_effect(&graph, &tracked, &ReportEffect::Safety.key(), routes);
        let callers = trace
            .nodes()
            .filter_map(|node| node.sites.source.map(|site| site.edge))
            .map(|invocation| graph.stable_function(graph.invocation(invocation).caller()))
            .collect::<BTreeSet<_>>();
        let contract_seeds = trace
            .nodes()
            .filter(|node| {
                matches!(
                    node.origin(),
                    super::TrackedOrigin::DocumentedInvocation { .. }
                )
            })
            .count();
        (callers, contract_seeds)
    };

    assert_eq!(
        trace_sources(Some(vec![String::from("middle")]), &routes).0,
        BTreeSet::from([middle])
    );
    assert_eq!(
        trace_sources(Some(vec![String::from("crate")]), &routes).0,
        BTreeSet::from([app])
    );
    assert_eq!(
        trace_sources(Some(vec![String::from("other")]), &routes).0,
        BTreeSet::from([other])
    );
    assert_eq!(
        trace_sources(Some(vec![String::from("leaf")]), &routes).1,
        0
    );
    assert_eq!(trace_sources(Some(Vec::new()), &routes).1, 0);
    assert_eq!(
        trace_sources(None, &routes).0,
        BTreeSet::from([app, middle, other])
    );

    let uncalled = crate::trace::RootRoutes::new(
        &graph,
        &[graph.function(documented).expect("contract root")],
    );
    assert_eq!(
        trace_sources(Some(vec![String::from("leaf")]), &uncalled).1,
        0
    );
    assert_eq!(
        trace_sources(Some(vec![String::from("app")]), &uncalled).1,
        0
    );
}

fn origin_function(
    graph: &InvocationGraph,
    origin: &super::TrackedOrigin,
) -> crate::trace::FunctionId {
    match *origin {
        super::TrackedOrigin::DocumentedInvocation { invocation, .. }
        | super::TrackedOrigin::Concrete(super::ConcreteSource::Invocation { invocation }) => {
            graph.caller(invocation)
        }
        super::TrackedOrigin::Concrete(super::ConcreteSource::Effect { owner, .. }) => {
            graph.function(owner).unwrap()
        }
    }
}

fn assert_one_caller_seed(trace: &super::EffectTrace) {
    let mut nodes = trace.nodes().filter(|node| {
        matches!(
            node.origin(),
            super::TrackedOrigin::DocumentedInvocation { .. }
        )
    });
    let seed = nodes.next().expect("caller's obligation");
    assert!(nodes.next().is_none());
    let state = seed.state();
    let site = seed.sites.source.expect("originating invocation");
    assert_eq!(
        *seed.origin(),
        super::TrackedOrigin::DocumentedInvocation {
            contract: state.contract().unwrap(),
            invocation: site.edge,
        }
    );
    assert!(state.remaining().len() > 0);
}

#[test]
fn documented_operation_stops_at_contract_and_only_obligation_reaches_caller() {
    let (trace, artifact) = contract_boundary_trace(ContractBoundaryScenario::Operation);
    assert!(trace.handled().any(|handled| matches!(
        (handled.origin(), handled.termination()),
        (
            super::TrackedOrigin::Concrete(_),
            super::TrackedTermination::ContractBoundary
        )
    )));
    assert_one_caller_seed(&trace);
    let root = stable_function(9_970);
    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &{
            let mut config = crate::config::test_config();
            config.analysis.marker_probing = MarkerProbing::SourceCallsite;
            config
        },
    )
    .expect("effect report");
    let safety_findings = reports[0]
        .findings
        .iter()
        .filter(|finding| finding.effect.key == ReportEffect::Safety.key())
        .collect::<Vec<_>>();
    assert!(
        matches!(
            safety_findings.as_slice(),
            [InterpretedFinding {
                kind: InterpretedFindingKind::DocumentedObligation,
                ..
            }]
        ),
        "safety findings: {safety_findings:#?}"
    );
}

#[test]
fn overlapping_namespace_rules_preserve_definition_trust_for_missing_body_coverage() {
    let root = stable_function(1);
    let artifact = ArtifactFacts::new(
        vec![body(root, "sample::root", vec![], vec![], vec![], vec![])],
        vec![],
    )
    .unwrap();
    let graph = graph_for_all_bodies(&artifact).unwrap();
    let config = crate::config::test_from_manifest_str(
        r#"
        [safety]
        ignored-namespaces = ["sample::root"]
        trusted-boundary-namespaces = ["sample::root"]
    "#,
    )
    .unwrap();
    let policy = super::EffectBoundaries::resolve(
        &artifact,
        &graph,
        &artifact.definition_namespace_index(),
        config.effect("safety"),
    );
    let function = graph.function(root).unwrap();
    assert!(policy.is_ignored_function(function));
    assert!(!policy.is_trusted_function(function));
    assert!(!policy.is_trusted_coverage_body(function));
    assert!(policy.is_trusted_definition(root));
    assert!(policy.configured_body_trust(&graph, function));
}

#[test]
fn ignored_caller_stops_both_concrete_and_documented_effects_at_the_function() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::IgnoredCaller);
    let origins: Vec<_> = trace
        .handled()
        .filter(|handled| {
            matches!(handled.site(), crate::trace::TerminationSite::Function(_))
                && *handled.termination() == super::TrackedTermination::IgnoredBoundary
        })
        .map(crate::trace::HandledTrace::origin)
        .collect();
    assert!(
        origins
            .iter()
            .any(|origin| matches!(origin, super::TrackedOrigin::Concrete(_)))
    );
    assert!(
        origins
            .iter()
            .any(|origin| matches!(origin, super::TrackedOrigin::DocumentedInvocation { .. }))
    );
    assert_eq!(trace.escaped().len(), 0);
}

#[test]
fn locally_justified_operation_still_exposes_documented_contract() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::JustifiedOperation);
    assert!(!trace.handled().any(|handled| matches!(
        handled.termination(),
        super::TrackedTermination::ContractBoundary
    )));
    assert_one_caller_seed(&trace);
}

#[test]
fn documented_contract_without_an_operation_still_gets_a_seed() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::DocumentationOnly);
    assert_one_caller_seed(&trace);
}

#[test]
fn uncalled_root_contract_stops_the_incoming_obligation() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::CallerContract);
    assert!(trace.handled().any(|handled| matches!(
        (handled.origin(), handled.termination()),
        (
            super::TrackedOrigin::DocumentedInvocation { .. },
            super::TrackedTermination::ContractBoundary
        )
    )));
    assert_one_caller_seed(&trace);
}

#[test]
fn documentation_only_call_stops_at_the_callers_contract() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::DocumentationChain);
    assert_one_caller_seed(&trace);
    assert!(trace.handled().any(|handled| matches!(
        (handled.origin(), handled.termination()),
        (
            super::TrackedOrigin::DocumentedInvocation { .. },
            super::TrackedTermination::ContractBoundary
        )
    )));
}

#[test]
fn distinct_operations_stop_at_one_contract() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::DistinctOperations);
    assert_eq!(
        trace
            .handled()
            .filter(|handled| matches!(
                handled.termination(),
                super::TrackedTermination::ContractBoundary
            ))
            .count(),
        2
    );
    assert_one_caller_seed(&trace);
}

#[test]
fn many_operations_share_one_documentation_traversal() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::ManyOperations);
    assert_eq!(
        trace
            .nodes()
            .filter(|node| matches!(node.origin(), super::TrackedOrigin::Concrete(_)))
            .count(),
        128
    );
    assert_one_caller_seed(&trace);
    assert_eq!(trace.escaped().count(), 1);
}

#[test]
fn converging_panic_sources_share_state_and_retain_both_origins() {
    let root = function_in_crate(42, 0);
    let mut calls = Vec::new();
    let mut bodies = Vec::new();
    for (id, path) in [(1, "sample::left"), (2, "sample::right")] {
        let source = function_in_crate(42, id.into());
        calls.push(call(id, target(source, path)));
        let panic = EffectFact {
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            kind: EffectKind::new("bounds-check"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            marker_anchor_ranges: vec![],
            macro_expansions: vec![],
        };
        bodies.push(body(source, path, vec![], vec![panic], vec![], vec![]));
    }
    bodies.push(body(root, "sample::root", calls, vec![], vec![], vec![]));
    let artifact = ArtifactFacts::new(bodies, vec![]).unwrap();
    let graph = graph_for_all_bodies(&artifact).unwrap();
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
    let config = crate::config::test_config();
    let domain = effect::<Panic>(config.effect("panic"));
    let (concrete, boundaries) = probe_concrete_effect(
        &artifact,
        &graph,
        &annotations,
        &artifact.definition_namespace_index(),
        domain.as_ref(),
    )
    .unwrap();
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(domain.key().clone(), &boundaries)],
    );
    let root = graph.function(root).unwrap();
    let trace = crate::trace::trace_effect(
        &graph,
        &super::TrackedEffect::new(&concrete, &obligations, &boundaries),
        domain.key(),
        &crate::trace::RootRoutes::new(&graph, &[root]),
    );
    let mut nodes = trace.nodes().filter(|node| node.function() == root);
    let left = nodes.next().unwrap();
    let right = nodes.next().unwrap();
    assert!(nodes.next().is_none());
    assert_ne!(left.origin(), right.origin());
    assert!(std::ptr::eq(left.state(), right.state()));
}

fn panic_fact() -> EffectFact {
    EffectFact {
        id: EffectId::new(0),
        effect: EffectKey::new("panic"),
        kind: EffectKind::new("bounds-check"),
        effect_group: None,
        source_range: None,
        expanded_range: None,
        marker_anchor_ranges: vec![],
        macro_expansions: vec![],
    }
}

/// Trace the panic effect through `bodies` from `roots`.
fn panic_trace(
    bodies: Vec<FunctionFact>,
    roots: &[FunctionId],
    record_merged_arrivals: bool,
) -> (crate::trace::EffectTrace, Vec<crate::trace::FunctionId>) {
    let artifact = ArtifactFacts::new(bodies, vec![]).unwrap();
    let graph = graph_for_all_bodies(&artifact).unwrap();
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
    let config = crate::config::test_config();
    let domain = effect::<Panic>(config.effect("panic"));
    let (concrete, boundaries) = probe_concrete_effect(
        &artifact,
        &graph,
        &annotations,
        &artifact.definition_namespace_index(),
        domain.as_ref(),
    )
    .unwrap();
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(domain.key().clone(), &boundaries)],
    );
    let roots = roots
        .iter()
        .map(|&root| graph.function(root).unwrap())
        .collect::<Vec<_>>();
    let trace = crate::trace::trace_effect_with(
        &graph,
        &super::TrackedEffect::new(&concrete, &obligations, &boundaries),
        domain.key(),
        &crate::trace::RootRoutes::new(&graph, &roots),
        crate::trace::TraceMode {
            record_merged_arrivals,
        },
    );
    (trace, roots)
}

/// root -> mid -> {left, right} -> sink, where sink panics and left recurses.
fn diamond_trace(
    record_merged_arrivals: bool,
) -> (crate::trace::EffectTrace, crate::trace::FunctionId) {
    let root = function_in_crate(42, 0);
    let mid = function_in_crate(42, 1);
    let left = function_in_crate(42, 2);
    let right = function_in_crate(42, 3);
    let sink = function_in_crate(42, 4);
    let bodies = vec![
        body(
            root,
            "sample::root",
            vec![call(0, target(mid, "sample::mid"))],
            vec![],
            vec![],
            vec![],
        ),
        body(
            mid,
            "sample::mid",
            vec![
                call(0, target(left, "sample::left")),
                call(1, target(right, "sample::right")),
            ],
            vec![],
            vec![],
            vec![],
        ),
        body(
            left,
            "sample::left",
            vec![
                call(0, target(sink, "sample::sink")),
                call(1, target(left, "sample::left")),
            ],
            vec![],
            vec![],
            vec![],
        ),
        body(
            right,
            "sample::right",
            vec![call(0, target(sink, "sample::sink"))],
            vec![],
            vec![],
            vec![],
        ),
        body(
            sink,
            "sample::sink",
            vec![],
            vec![panic_fact()],
            vec![],
            vec![],
        ),
    ];
    let (trace, roots) = panic_trace(bodies, &[root], record_merged_arrivals);
    (trace, roots[0])
}

fn root_paths(
    trace: &crate::trace::EffectTrace,
    root: crate::trace::FunctionId,
) -> Vec<Vec<crate::trace::InvocationId>> {
    trace
        .escaped()
        .filter(|&(_, node)| trace.node(node).unwrap().function() == root)
        .flat_map(|(_, node)| trace.simple_paths(node))
        .map(|path| path.into_iter().map(|site| site.edge).collect())
        .collect()
}

#[test]
fn merged_propagation_reports_one_witness_path_through_a_diamond() {
    let (trace, root) = diamond_trace(false);
    let paths = root_paths(&trace, root);
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].len(), 3);
}

#[test]
fn recorded_merged_arrivals_list_every_simple_path_through_a_diamond() {
    let (trace, root) = diamond_trace(true);
    let paths = root_paths(&trace, root);
    // The recursive self-call on `left` is never unrolled.
    assert_eq!(paths.len(), 2);
    assert!(paths.iter().all(|path| path.len() == 3));
    assert_ne!(paths[0], paths[1]);
    assert_eq!(paths[0].first(), paths[1].first());
}

#[test]
fn recording_merged_arrivals_does_not_change_propagation() {
    let (merged, _) = diamond_trace(false);
    let (recorded, _) = diamond_trace(true);
    assert!(merged.nodes().eq(recorded.nodes()));
    assert!(merged.escaped().eq(recorded.escaped()));
    assert_eq!(merged.handled().len(), recorded.handled().len());
}

/// outer -> inner -> {left, right} -> sink, where both outer and inner are roots.
#[test]
fn simple_paths_pass_through_merged_arrivals_at_another_root() {
    let outer = function_in_crate(43, 0);
    let inner = function_in_crate(43, 1);
    let left = function_in_crate(43, 2);
    let right = function_in_crate(43, 3);
    let sink = function_in_crate(43, 4);
    let bodies = vec![
        body(
            outer,
            "sample::outer",
            vec![call(0, target(inner, "sample::inner"))],
            vec![],
            vec![],
            vec![],
        ),
        body(
            inner,
            "sample::inner",
            vec![
                call(0, target(left, "sample::left")),
                call(1, target(right, "sample::right")),
            ],
            vec![],
            vec![],
            vec![],
        ),
        body(
            left,
            "sample::left",
            vec![call(0, target(sink, "sample::sink"))],
            vec![],
            vec![],
            vec![],
        ),
        body(
            right,
            "sample::right",
            vec![call(0, target(sink, "sample::sink"))],
            vec![],
            vec![],
            vec![],
        ),
        body(
            sink,
            "sample::sink",
            vec![],
            vec![panic_fact()],
            vec![],
            vec![],
        ),
    ];
    let (trace, roots) = panic_trace(bodies, &[outer, inner], true);
    // Each call into `inner` is its own root arrival.
    assert_eq!(root_paths(&trace, roots[1]).len(), 2);
    let paths = root_paths(&trace, roots[0]);
    assert_eq!(paths.len(), 2);
    assert!(paths.iter().all(|path| path.len() == 3));
    assert_ne!(paths[0], paths[1]);
}

#[test]
fn documented_call_starts_with_its_callers_provenance() {
    use std::collections::BTreeSet;

    for (scenario, effective_crates) in [
        (
            ContractBoundaryScenario::EqualTrust,
            BTreeSet::from([9_970]),
        ),
        (
            ContractBoundaryScenario::DistinctTrust,
            BTreeSet::from([123, 9_970]),
        ),
    ] {
        let (trace, _) = contract_boundary_trace(scenario);
        let stops = trace
            .handled()
            .filter(|handled| {
                matches!(
                    handled.termination(),
                    super::TrackedTermination::ContractBoundary
                )
            })
            .map(|handled| trace.node(handled.node().unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(stops.len(), 2);
        assert_ne!(stops[0].origin(), stops[1].origin());
        assert_eq!(
            stops
                .iter()
                .map(|node| node.state().provenance().effective_crate())
                .collect::<BTreeSet<_>>(),
            effective_crates,
        );

        let starts = trace
            .nodes()
            .filter(|node| {
                matches!(
                    node.origin(),
                    super::TrackedOrigin::DocumentedInvocation { .. }
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(starts.len(), 1);
        let start = starts[0];
        let provenance = start.state().provenance();
        assert_eq!(provenance.effective_crate(), 9_970);
        assert_eq!(
            start.function(),
            trace
                .node(trace.escaped().next().unwrap().1)
                .unwrap()
                .function()
        );
    }
}

#[test]
fn recursive_obligation_callers_only_stop_on_repeated_state() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::RecursiveCallers);

    // The first self-call changes callback provenance. Both versions of
    // the obligation must reach the root via wrapper.
    let escaped: Vec<_> = trace
        .escaped()
        .map(|(_, id)| trace.node(id).unwrap().state().provenance())
        .collect();
    assert_eq!(escaped.len(), 2);
    assert_ne!(escaped[0], escaped[1]);

    assert_eq!(trace.unknown().count(), 0);
}

#[test]
fn contract_cycle_has_two_finite_invocation_origins() {
    let (trace, _) = contract_boundary_trace(ContractBoundaryScenario::ContractCycle);
    assert!(trace.handled().any(|handled| matches!(
        (handled.origin(), handled.termination()),
        (
            super::TrackedOrigin::DocumentedInvocation { .. },
            super::TrackedTermination::ContractBoundary
        )
    )));
    assert!(trace.nodes().count() < 100);
    let origins: std::collections::HashSet<_> = trace
        .nodes()
        .filter_map(|node| match node.origin() {
            super::TrackedOrigin::DocumentedInvocation { invocation, .. } => Some(invocation),
            super::TrackedOrigin::Concrete(_) => None,
        })
        .collect();
    assert_eq!(origins.len(), 2);
    assert_eq!(trace.escaped().count(), 0);
    assert_eq!(trace.unknown().count(), 0);
}

#[test]
fn registered_effect_gets_default_concrete_reporting_without_an_adapter() {
    let root = stable_function(9_900);
    let artifact = ArtifactFacts::new(
        vec![body(
            root,
            "sample::allocates",
            Vec::new(),
            vec![EffectFact {
                marker_anchor_ranges: Vec::new(),
                id: EffectId::new(0),
                effect: EffectKey::new(Allocation::EFFECT_NAME),
                effect_group: None,
                source_range: None,
                expanded_range: None,
                macro_expansions: Vec::new(),
                kind: EffectKind::new("heap-allocation"),
            }],
            Vec::new(),
            Vec::new(),
        )],
        Vec::new(),
    )
    .expect("custom effect artifact");
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let namespaces = artifact.definition_namespace_index();
    let allocation_config = crate::config::test_config().effect("panic").clone();
    let allocation = effect::<Allocation>(&allocation_config);
    let (concrete, boundaries) = probe_concrete_effect(
        &artifact,
        &graph,
        &annotations,
        &namespaces,
        allocation.as_ref(),
    )
    .expect("custom concrete effect");
    let config = crate::config::test_config();
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(EffectKey::new(Allocation::EFFECT_NAME), &boundaries)],
    );
    let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
    let trace = crate::trace::trace_effect(
        &graph,
        &tracked,
        &EffectKey::new(Allocation::EFFECT_NAME),
        &crate::trace::RootRoutes::new(&graph, &[graph.function(root).expect("root function")]),
    );
    let findings = super::active_node_findings(
        &artifact,
        &graph,
        &annotations,
        &EffectMetadata::of::<Allocation>(),
        &tracked,
        &trace,
        super::ActiveRootNodeIndex::new(&trace, graph.function_count())
            .nodes(graph.function(root).expect("root function")),
        &InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        },
        AnnotationProbingFact::SourceCallsite,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        None,
        &mut super::SiteRenderer::default(),
    )
    .concrete;

    assert!(matches!(
        findings.as_slice(),
        [InterpretedFinding {
            effect,
            kind: InterpretedFindingKind::Operation { operation },
            ..
        }] if effect.key.as_str() == "allocation" && operation.as_str() == "heap-allocation"
    ));
    assert!(matches!(
        findings[0].sites.source.as_deref(),
        Some(InterpretedSite {
            kind: InterpretedSiteKind::EffectOperation,
            target_path: Some(target),
            ..
        }) if target == "heap allocation"
    ));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "compare documentation policies with the same registered effect"
)]
fn invocation_fact_controls_documentation_policy_for_a_registered_effect() {
    fn findings(requires_documented_obligation: bool) -> Vec<InterpretedFinding> {
        let root = stable_function(9_910);
        let callee = stable_function(9_911);
        let mut invocation = call(0, target(callee, "sample::allocator"));
        invocation.invocation_effects.push(InvocationEffectFact {
            effect: EffectKey::new(Allocation::EFFECT_NAME),
            kind: EffectKind::new("heap-allocation-call"),
            effect_group: invocation.effect_group,
            requires_documented_obligation,
        });
        let artifact = ArtifactFacts::new(
            vec![
                body(
                    root,
                    "sample::root",
                    vec![invocation],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                body(
                    callee,
                    "sample::allocator",
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
            ],
            Vec::new(),
        )
        .expect("custom invocation artifact");
        let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
        let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
        let namespaces = artifact.definition_namespace_index();
        let allocation_config = crate::config::test_config().effect("panic").clone();
        let allocation = effect::<Allocation>(&allocation_config);
        let (concrete, boundaries) = probe_concrete_effect(
            &artifact,
            &graph,
            &annotations,
            &namespaces,
            allocation.as_ref(),
        )
        .expect("allocation effect");
        let config = crate::config::test_config();
        let obligations = super::ObligationTracker::probe(
            &graph,
            &annotations,
            config.analysis.effect_doc_matching,
            [(EffectKey::new(Allocation::EFFECT_NAME), &boundaries)],
        );
        let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
        let trace = crate::trace::trace_effect(
            &graph,
            &tracked,
            &EffectKey::new(Allocation::EFFECT_NAME),
            &crate::trace::RootRoutes::new(&graph, &[graph.function(root).expect("root function")]),
        );
        super::active_node_findings(
            &artifact,
            &graph,
            &annotations,
            &EffectMetadata::of::<Allocation>(),
            &tracked,
            &trace,
            super::ActiveRootNodeIndex::new(&trace, graph.function_count())
                .nodes(graph.function(root).expect("root function")),
            &InterpretationRoot {
                function: root,
                path: String::from("sample::root"),
                kind: ReportRootKind::Concrete,
            },
            AnnotationProbingFact::SourceCallsite,
            root.def_path_hash.stable_crate_id(),
            &ArtifactAnalysisGraph::default(),
            None,
            &mut super::SiteRenderer::default(),
        )
        .concrete
    }

    assert!(matches!(
        findings(true).as_slice(),
        [InterpretedFinding {
            kind: InterpretedFindingKind::UndocumentedInvocation { operation },
            marker_evidence: None,
            ..
        }] if operation.as_str() == "heap-allocation-call"
    ));
    assert!(matches!(
        findings(false).as_slice(),
        [InterpretedFinding {
            kind: InterpretedFindingKind::Invocation { operation },
            marker_evidence: Some(_),
            ..
        }] if operation.as_str() == "heap-allocation-call"
    ));
}

#[test]
fn local_justification_does_not_hide_required_invocation_documentation() {
    let root = stable_function(9_920);
    let callee = stable_function(9_921);
    let mut invocation = call(0, target(callee, "sample::unsafe_callee"));
    mark_safety_invocation(&mut invocation);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![invocation],
                Vec::new(),
                vec![shared_justification_marker(
                    0,
                    "local-safety-justification",
                    annotation_kind::<Safety>(AnnotationRole::Justification),
                    AnnotationTargetFact::Call(CallId::new(0)),
                )],
                Vec::new(),
            ),
            body(
                callee,
                "sample::unsafe_callee",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("justified unsafe invocation artifact");
    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &crate::config::test_config(),
    )
    .expect("effect report");

    assert!(
        reports[0].findings.iter().any(|finding| matches!(
            finding.kind,
            InterpretedFindingKind::UndocumentedInvocation { .. }
        )),
        "findings: {:#?}",
        reports[0].findings
    );
}

#[test]
fn undocumented_call_justification_is_local_to_each_sibling_root() {
    let marked = function_in_crate(1, 10);
    let documented = function_in_crate(1, 11);
    let helper = function_in_crate(1, 12);
    let callee = function_in_crate(1, 13);
    let mut unsafe_call = call(0, target(callee, "sample::unsafe_callee"));
    mark_safety_invocation(&mut unsafe_call);
    let helper_call = call(0, target(helper, "sample::helper"));
    let artifact = ArtifactFacts::new(
        vec![
            body(
                marked,
                "sample::marked",
                vec![helper_call.clone()],
                vec![],
                vec![shared_justification_marker(
                    0,
                    "safety",
                    annotation_kind::<Safety>(AnnotationRole::Justification),
                    AnnotationTargetFact::Call(CallId::new(0)),
                )],
                vec![],
            ),
            body(
                documented,
                "sample::documented",
                vec![helper_call],
                vec![],
                vec![marker(
                    0,
                    annotation_kind::<Safety>(AnnotationRole::Contract),
                    AnnotationTargetFact::Function(documented),
                )],
                vec![],
            ),
            body(
                helper,
                "sample::helper",
                vec![unsafe_call],
                vec![],
                vec![],
                vec![],
            ),
            body(
                callee,
                "sample::unsafe_callee",
                vec![],
                vec![],
                vec![],
                vec![],
            ),
        ],
        vec![],
    )
    .unwrap();
    let roots = [
        (marked, "sample::marked"),
        (documented, "sample::documented"),
    ]
    .map(concrete_root);
    let mut config = crate::config::test_config();
    config.analysis.marker_probing = MarkerProbing::SourceCallsite;
    let reports = trace_workspace(
        &artifact,
        1,
        &ArtifactAnalysisGraph::default(),
        &roots,
        &config,
    )
    .unwrap();
    let findings = |index: usize| {
        reports[index]
            .findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding.kind,
                    InterpretedFindingKind::UndocumentedInvocation { .. }
                )
            })
            .collect::<Vec<_>>()
    };
    let marked_findings = findings(0);
    assert_eq!(marked_findings.len(), 1);
    let sites = &marked_findings[0].sites;
    assert_eq!(sites.sink.as_ref().unwrap().caller, marked);
    assert_eq!(sites.source.as_ref().unwrap().caller, helper);
    assert!(findings(1).is_empty());
}

fn function_in_crate(stable_crate_id: u64, index: u64) -> FunctionId {
    let value = format!("{stable_crate_id:016x}{index:016x}");
    let hash = serde_json::from_str::<StableDefPathHash>(&format!("\"{value}\""))
        .expect("valid stable hash");
    FunctionId::generic(hash)
}

fn exact_function(definition: FunctionId, index: u64) -> FunctionId {
    let value = format!("{index:016x}{:016x}", index + 200);
    let instance = serde_json::from_str::<StableInstanceHash>(&format!("\"{value}\""))
        .expect("valid stable instance hash");
    FunctionId::exact(definition.def_path_hash, instance)
}

fn source_finding_with_trace_call(caller: FunctionId, call: u32) -> InterpretedFinding {
    InterpretedFinding {
        effect: EffectMetadata::of::<Panic>(),
        kind: InterpretedFindingKind::Invocation {
            operation: EffectKind::new("configured-invocation"),
        },
        function: stable_function(90),
        function_path: String::from("sample::panic_source"),
        callee: None,
        source_range: None,
        contract_source_range: None,
        marker_evidence: None,
        sites: InterpretedSites {
            source: Some(std::sync::Arc::new(InterpretedSite {
                caller,
                caller_path: String::from("sample::caller"),
                call: CallId::new(call),
                kind: InterpretedSiteKind::Reachability(CallKindFact::DirectCall),
                source_range: Some(SourceRangeFact {
                    file: SourceFileId::new("normalized-source"),
                    byte_start: 10,
                    byte_end: 20,
                }),
                target: Some(stable_function(90)),
                target_path: Some(String::from("sample::panic_source")),
            })),
            ..InterpretedSites::default()
        },
        missing_requirements: Vec::new(),
        requirements: Vec::new(),
        trace_id: None,
        paths: Vec::new(),
    }
}

#[test]
fn only_external_sources_with_verified_evidence_drop_justification_sites() {
    let dependencies = loaded_dependency(
        2,
        ArtifactFacts::new(Vec::new(), Vec::new()).expect("empty dependency"),
    );
    let auditable = |crate_id, evidence| {
        let mut finding = source_finding_with_trace_call(stable_function(91), 1);
        finding.function = function_in_crate(crate_id, 1);
        finding.marker_evidence = evidence;
        source_is_auditable(&finding, 1, &dependencies)
    };
    let unverified =
        MarkerEvidenceState::Unverified(UnverifiedMarkerProbeReason::SourceUnavailable);
    // Local sources always keep their placement site.
    assert!(!auditable(1, Some(MarkerEvidenceState::VerifiedAbsent)));
    // Dependency and unknown external sources keep it until evidence is verified.
    for crate_id in [2, 3] {
        assert!(auditable(
            crate_id,
            Some(MarkerEvidenceState::VerifiedAbsent)
        ));
        assert!(auditable(crate_id, Some(MarkerEvidenceState::Present)));
        assert!(!auditable(crate_id, Some(unverified)));
        assert!(!auditable(crate_id, None));
    }
}

#[test]
fn source_finding_identity_distinguishes_calls_but_merges_instance_aliases() {
    let generic_caller = stable_function(91);
    let first = source_finding_with_trace_call(generic_caller, 1);
    let second = source_finding_with_trace_call(generic_caller, 2);
    assert!(
        !same_source_finding(&first, &second),
        "two calls in one body remain distinct even when their ranges normalize identically"
    );

    let first_instance = exact_function(generic_caller, 92);
    let second_instance = exact_function(generic_caller, 93);
    let first = source_finding_with_trace_call(first_instance, 1);
    let second = source_finding_with_trace_call(second_instance, 2);
    assert!(
        same_source_finding(&first, &second),
        "the same source call projected through two instances remains one finding"
    );
}

#[test]
fn macro_presented_sources_merge_across_expanding_functions() {
    let expansion = |caller, call| {
        let mut finding = source_finding_with_trace_call(caller, call);
        let source = finding.sites.source.as_mut().expect("source site");
        std::sync::Arc::make_mut(source).caller_path = String::from("macro sample::first");
        finding
    };
    let left = expansion(stable_function(91), 1);
    let right = expansion(stable_function(94), 2);
    assert!(
        same_source_finding(&left, &right),
        "expansions of one macro site in different functions are one finding"
    );
    let fingerprint = |finding| {
        use std::hash::{BuildHasher, BuildHasherDefault};
        BuildHasherDefault::<rustc_data_structures::fx::FxHasher>::default()
            .hash_one(super::SourceFindingFingerprint(finding))
    };
    assert_eq!(fingerprint(&left), fingerprint(&right));
    assert!(
        !same_source_finding(
            &source_finding_with_trace_call(stable_function(91), 1),
            &source_finding_with_trace_call(stable_function(94), 2),
        ),
        "calls in different functions stay distinct outside macros"
    );
}

#[test]
fn source_deduplication_preserves_non_transitive_first_seen_matching() {
    let caller = stable_function(91);
    let a = source_finding_with_trace_call(caller, 1);
    let b = source_finding_with_trace_call(exact_function(caller, 92), 3);
    let c = source_finding_with_trace_call(caller, 2);
    assert!(same_source_finding(&a, &b));
    assert!(same_source_finding(&b, &c));
    assert!(!same_source_finding(&a, &c));
    assert_eq!(
        super::deduplicate_source_findings(vec![a.clone(), b.clone(), c.clone()]),
        vec![a.clone(), c.clone()]
    );
    assert_eq!(
        super::deduplicate_source_findings(vec![b.clone(), a, c]),
        vec![b]
    );
}

#[test]
fn source_deduplication_retains_distinct_states_even_with_hash_collisions() {
    let base = source_finding_with_trace_call(stable_function(91), 1);
    let mut variants = vec![base.clone()];
    let mutations: &[fn(&mut InterpretedFinding)] = &[
        |f| f.effect = EffectMetadata::of::<Safety>(),
        |f| f.kind = InterpretedFindingKind::DocumentedObligation,
        |f| f.marker_evidence = Some(MarkerEvidenceState::VerifiedAbsent),
        |f| f.function_path.push_str("::other"),
        |f| {
            std::sync::Arc::make_mut(f.sites.source.as_mut().unwrap())
                .source_range
                .as_mut()
                .unwrap()
                .byte_end += 1;
        },
        |f| std::sync::Arc::make_mut(f.sites.source.as_mut().unwrap()).target_path = None,
        |f| {
            std::sync::Arc::make_mut(f.sites.source.as_mut().unwrap())
                .caller_path
                .push_str("::alias");
        },
        |f| std::sync::Arc::make_mut(f.sites.source.as_mut().unwrap()).call = CallId::new(2),
        |f| f.sites.source = None,
        |f| {
            f.requirements
                .push(crate::artifact::ContractRequirementFact {
                    name: "valid".into(),
                    condition: "input is valid".into(),
                    structural_path: vec![0],
                    source_range: None,
                });
        },
        |f| {
            f.missing_requirements
                .push(crate::artifact::ContractRequirementFact {
                    name: "valid".into(),
                    condition: "input is valid".into(),
                    structural_path: vec![0],
                    source_range: None,
                });
        },
    ];
    for mutate in mutations {
        let mut finding = base.clone();
        mutate(&mut finding);
        variants.push(finding);
    }
    let input = variants
        .iter()
        .flat_map(|f| [f.clone(), f.clone()])
        .collect::<Vec<_>>();
    assert_eq!(super::deduplicate_source_findings(input.clone()), variants);
    assert_eq!(
        super::deduplicate_source_findings_with(input, |_| 0, same_source_finding),
        variants
    );
}

#[test]
fn source_deduplication_ignores_non_identity_fields() {
    let first = source_finding_with_trace_call(stable_function(91), 1);
    let mut alias = first.clone();
    alias.function = stable_function(100);
    assert_eq!(
        super::deduplicate_source_findings(vec![first.clone(), alias]),
        vec![first]
    );
}

#[test]
fn source_deduplication_comparisons_scale_with_duplicates_not_all_findings() {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    for count in [1000, 2000, 4000] {
        let input = (0..count)
            .flat_map(|index| {
                let mut finding = source_finding_with_trace_call(stable_function(91), 1);
                finding.function_path = format!("sample::source_{index}");
                [finding.clone(), finding]
            })
            .collect();
        let hashes = RandomState::new();
        let mut comparisons = 0;
        let output = super::deduplicate_source_findings_with(
            input,
            |finding| hashes.hash_one(super::SourceFindingFingerprint(finding)),
            |left, right| {
                comparisons += 1;
                same_source_finding(left, right)
            },
        );
        assert_eq!(output.len(), count);
        assert!(
            comparisons <= count * 2,
            "{comparisons} comparisons for {count} distinct findings"
        );
    }
}

fn attributes(path: &str) -> FunctionAttributesFact {
    FunctionAttributesFact {
        is_unsafe: false,
        is_exported: true,
        has_rust_body: true,
        is_foreign: false,
        namespace_candidates: vec![path.to_owned()],
    }
}

fn target(function: FunctionId, path: &str) -> CallTargetFact {
    CallTargetFact::Function(FunctionTargetFact {
        function,
        display_path: path.to_owned(),
        attributes: attributes(path),
        contracts: FunctionContractsFact::default(),
    })
}

fn bodyless_declaration(
    function: FunctionId,
    path: &str,
    contracts: FunctionContractsFact,
) -> CallTargetFact {
    let mut declaration_attributes = attributes(path);
    declaration_attributes.has_rust_body = false;
    CallTargetFact::OpaqueBoundary {
        description: format!("unresolved implementation of `{path}`"),
        target: Some(OpaqueTargetFact::Trait(FunctionTargetFact {
            function,
            display_path: path.to_owned(),
            attributes: declaration_attributes,
            contracts,
        })),
    }
}

fn whole_contract() -> ContractFact {
    ContractFact {
        source_range: None,
        requirements: Vec::new(),
    }
}

fn effect_contracts(
    panic: Option<ContractFact>,
    safety: Option<ContractFact>,
) -> FunctionContractsFact {
    let mut effects = Vec::new();
    if let Some(contract) = panic {
        effects.push(EffectContractFact {
            effect: ReportEffect::Panic.key(),
            contract,
        });
    }
    if let Some(contract) = safety {
        effects.push(EffectContractFact {
            effect: ReportEffect::Safety.key(),
            contract,
        });
    }
    FunctionContractsFact { effects }
}

fn call(id: u32, target: CallTargetFact) -> CallFact {
    CallFact {
        marker_anchor_ranges: Vec::new(),
        callback_boundary: None,
        callable_arguments: Vec::new(),
        id: CallId::new(id),
        call_site: CallSiteId::new(0),
        kind: CallKindFact::DirectCall,
        effect_group: Some(EffectGroupId::new(0)),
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

fn mark_safety_invocation(call: &mut CallFact) {
    call.invocation_effects.push(InvocationEffectFact {
        effect: ReportEffect::Safety.key(),
        kind: EffectKind::new("unsafe-call"),
        effect_group: call.effect_group,
        requires_documented_obligation: true,
    });
}

fn mark_panic_invocation(call: &mut CallFact) {
    call.invocation_effects.push(InvocationEffectFact {
        effect: ReportEffect::Panic.key(),
        kind: EffectKind::new("configured-invocation"),
        effect_group: call.effect_group,
        requires_documented_obligation: false,
    });
}

fn indirect_call(id: u32, site: u32, target: CallTargetFact) -> CallFact {
    let mut call = call(id, target);
    call.call_site = CallSiteId::new(site);
    call.kind = CallKindFact::IndirectCall;
    call.indirect_kind = Some(IndirectCallKindFact::DynamicDispatch);
    call
}

fn targetless_call(id: u32, site: u32, description: &str) -> CallFact {
    let mut call = indirect_call(
        id,
        site,
        CallTargetFact::OpaqueBoundary {
            description: description.to_owned(),
            target: None,
        },
    );
    call.indirect_kind = Some(IndirectCallKindFact::FunctionPointer);
    call
}

fn trusted_declaration_config() -> SniffTestConfig {
    crate::config::test_from_manifest_str(
        r#"
[panic]
trusted-boundary-namespaces = ["trusted::**"]
[panic.coverage]
unresolved-call-target = "warn"
[safety]
trusted-boundary-namespaces = ["trusted::**"]
[safety.coverage]
unresolved-call-target = "warn"
"#,
    )
    .expect("trusted declaration configuration")
}

fn assert_trusted_surface_findings(reports: &[RootInterpretation]) {
    let findings = reports
        .iter()
        .flat_map(|report| &report.findings)
        .collect::<Vec<_>>();
    assert!(
        findings.iter().all(|finding| !matches!(
            finding.kind,
            InterpretedFindingKind::UnresolvedCallTarget { .. }
        )),
        "trusted declaration surfaces should suppress unresolved coverage: {findings:#?}",
    );
    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                finding.effect.justification == "PANIC"
                    && matches!(finding.kind, InterpretedFindingKind::DocumentedObligation)
            })
            .count(),
        2,
        "the declaration's panic contract must remain a ObligationTracker source",
    );
    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                finding.effect.justification == "SAFETY"
                    && matches!(finding.kind, InterpretedFindingKind::DocumentedObligation)
            })
            .count(),
        2,
        "the declaration's safety contract must remain a ObligationTracker source",
    );
}

fn marker(id: u32, kind: AnnotationFactKind, target: AnnotationTargetFact) -> AnnotationFact {
    AnnotationFact {
        justification_count: 1,
        id: MarkerId::new(id),
        identity: format!("marker-{id}"),
        kind,
        source_range: None,
        target,
        applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
        satisfactions: Vec::new(),
        requirements: Vec::new(),
    }
}

fn shared_justification_marker(
    id: u32,
    identity: &str,
    kind: AnnotationFactKind,
    target: AnnotationTargetFact,
) -> AnnotationFact {
    let mut marker = marker(id, kind, target);
    marker.identity = identity.to_owned();
    marker
        .applicable_probing
        .push(AnnotationProbingFact::MacroDefinitionFirst);
    marker.satisfactions.push(AnnotationSatisfactionFact {
        requirement: None,
        reason: String::from("audited reason"),
        structural_path: None,
    });
    marker
}

fn unsafe_operation_with_provenance(id: u32, group: u32, macro_index: u64) -> EffectFact {
    EffectFact {
        marker_anchor_ranges: Vec::new(),
        id: EffectId::new(id),
        effect: EffectKey::new("safety"),
        effect_group: Some(EffectGroupId::new(group)),
        source_range: None,
        expanded_range: None,
        macro_expansions: ["outer", "inner"]
            .into_iter()
            .zip(0_u64..)
            .map(|(layer, offset)| MacroExpansionFact {
                macro_def: stable_function(macro_index + offset).def_path_hash,
                display_path: format!("sample::{layer}_unsafe_{id}"),
                source_range: None,
            })
            .collect(),
        kind: EffectKind::new("raw-pointer-dereference"),
    }
}

fn body(
    function: FunctionId,
    path: &str,
    calls: Vec<CallFact>,
    effects: Vec<EffectFact>,
    markers: Vec<AnnotationFact>,
    unverified_marker_probes: Vec<UnverifiedMarkerProbeFact>,
) -> FunctionFact {
    FunctionFact {
        function,
        provenance: FunctionFactProvenance::DefiningArtifact,
        is_fn_ptr_shim: false,
        display_path: path.to_owned(),
        attributes: attributes(path),
        contract_declaration: None,
        source_range: None,
        calls,
        effects,
        markers,
        unverified_marker_probes,
    }
}

fn loaded_dependency(stable_crate_id: u64, facts: ArtifactFacts) -> ArtifactAnalysisGraph {
    const TOOL_VERSION: &str = "report-test-tool";
    const RUSTC_VERSION: &str = "report-test-rustc";
    let directory = tempfile::tempdir().expect("dependency cache directory");
    let artifact_id = RustcArtifactId::new(stable_crate_id, format!("{stable_crate_id:032x}"));
    let cache = ArtifactAnalysisCache::new(
        TOOL_VERSION,
        RUSTC_VERSION,
        ArtifactInfo {
            package_version: None,
            id: artifact_id.clone(),
            crate_name: format!("dependency-{stable_crate_id}"),
            scope: ArtifactScope::Dependency,
        },
        Vec::new(),
        facts,
    )
    .expect("valid dependency cache");
    cache
        .write(directory.path())
        .expect("written dependency cache");
    let graph = ArtifactAnalysisGraph::load(
        directory.path(),
        &[ExternArtifactInput {
            name: format!("dependency_{stable_crate_id}"),
            artifact_id,
        }],
        &CacheExpectations {
            tool_version: TOOL_VERSION,
            rustc_version: RUSTC_VERSION,
        },
    );
    assert!(
        graph.is_complete(),
        "dependency graph: {:#?}",
        graph.failures().collect::<Vec<_>>()
    );
    graph
}

fn missing_body_targets(completeness: &DomainCompleteness) -> Vec<FunctionId> {
    completeness
        .reasons
        .iter()
        .map(|reason| match reason {
            IncompleteReason::MissingBody { function, .. } => *function,
        })
        .collect()
}

fn completeness_for(report: &RootInterpretation, effect: ReportEffect) -> &DomainCompleteness {
    &report.completeness.effects[&effect.key()]
}

fn desugared_declaration_body(
    base: u64,
    first_path: &str,
    first_has_contract: bool,
    second_path: &str,
) -> FunctionFact {
    let first_contracts = if first_has_contract {
        effect_contracts(Some(whole_contract()), None)
    } else {
        FunctionContractsFact::default()
    };
    body(
        stable_function(base),
        &format!("sample::root_{base}"),
        vec![
            indirect_call(
                0,
                0,
                bodyless_declaration(stable_function(base + 1), first_path, first_contracts),
            ),
            indirect_call(
                1,
                0,
                bodyless_declaration(
                    stable_function(base + 2),
                    second_path,
                    FunctionContractsFact::default(),
                ),
            ),
        ],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn unresolved_panic_count(reports: &[RootInterpretation], root: FunctionId) -> usize {
    reports
        .iter()
        .find(|report| report.root.function == root)
        .expect("root report")
        .findings
        .iter()
        .filter(|finding| {
            finding.effect.key == ReportEffect::Panic.key()
                && matches!(
                    finding.kind,
                    InterpretedFindingKind::UnresolvedCallTarget { .. }
                )
        })
        .count()
}

fn marker_evidence_fixture() -> (ArtifactFacts, InvocationGraph, FunctionId) {
    let owner = stable_function(0);
    let first_target = stable_function(1);
    let second_target = stable_function(2);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                owner,
                "sample::owner",
                vec![
                    call(0, target(first_target, "sample::first_target")),
                    call(1, target(second_target, "sample::second_target")),
                ],
                vec![
                    EffectFact {
                        marker_anchor_ranges: Vec::new(),
                        id: EffectId::new(0),
                        effect: EffectKey::new("panic"),
                        effect_group: None,
                        source_range: None,
                        expanded_range: None,
                        macro_expansions: Vec::new(),
                        kind: EffectKind::new("bounds-check"),
                    },
                    EffectFact {
                        marker_anchor_ranges: Vec::new(),
                        id: EffectId::new(1),
                        effect: EffectKey::new("safety"),
                        effect_group: Some(EffectGroupId::new(1)),
                        source_range: None,
                        expanded_range: None,
                        macro_expansions: Vec::new(),
                        kind: EffectKind::new("raw-pointer-dereference"),
                    },
                ],
                vec![
                    marker(
                        0,
                        annotation_kind::<Panic>(AnnotationRole::Justification),
                        AnnotationTargetFact::Call(CallId::new(1)),
                    ),
                    marker(
                        1,
                        annotation_kind::<Panic>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(0)),
                    ),
                    marker(
                        2,
                        annotation_kind::<Safety>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(1)),
                    ),
                ],
                vec![UnverifiedMarkerProbeFact {
                    kind: annotation_kind::<Safety>(AnnotationRole::Justification),
                    target: AnnotationTargetFact::Call(CallId::new(0)),
                    probing: AnnotationProbingFact::SourceCallsite,
                    reason: UnverifiedMarkerProbeReason::SourceUnavailable,
                }],
            ),
            body(
                first_target,
                "sample::first_target",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                second_target,
                "sample::second_target",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("valid marker evidence fixture");
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    (artifact, graph, owner)
}

#[test]
fn active_marker_probing_maps_to_the_persisted_probe_mode() {
    assert_eq!(
        annotation_probing_fact(MarkerProbing::SourceCallsite),
        AnnotationProbingFact::SourceCallsite
    );
    assert_eq!(
        annotation_probing_fact(MarkerProbing::MacroDefinitionFirst),
        AnnotationProbingFact::MacroDefinitionFirst
    );
}

#[test]
fn source_findings_project_marker_evidence_by_exact_effect_or_raw_call() {
    let (artifact, graph, owner) = marker_evidence_fixture();
    let invocation = graph
        .invocation_for_raw_call(owner, CallId::new(0))
        .expect("source invocation");
    let sibling = graph
        .invocation_for_raw_call(owner, CallId::new(1))
        .unwrap();
    assert_ne!(invocation, sibling);

    assert_eq!(
        effect_marker_evidence(
            &artifact,
            owner,
            EffectId::new(0),
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        MarkerEvidenceState::Present,
        "compiler assertions use panic evidence on their effect site"
    );
    assert_eq!(
        effect_marker_evidence(
            &artifact,
            owner,
            EffectId::new(1),
            annotation_kind::<Safety>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        MarkerEvidenceState::Present,
        "unsafe operations use safety evidence on their effect site"
    );
    assert_eq!(
        raw_call_marker_evidence(
            &artifact,
            &graph,
            invocation,
            CallId::new(0),
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        MarkerEvidenceState::VerifiedAbsent,
        "a sibling marker must not become evidence for this raw call"
    );
    assert_eq!(
        raw_call_marker_evidence(
            &artifact,
            &graph,
            sibling,
            CallId::new(1),
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        MarkerEvidenceState::Present,
        "the marker remains attached to its exact raw call"
    );
    assert_eq!(
        raw_call_marker_evidence(
            &artifact,
            &graph,
            invocation,
            CallId::new(0),
            annotation_kind::<Safety>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        MarkerEvidenceState::Unverified(UnverifiedMarkerProbeReason::SourceUnavailable),
        "unverified evidence remains attached to its exact raw call"
    );
    assert_eq!(
        effect_marker_evidence(
            &artifact,
            owner,
            EffectId::new(99),
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        MarkerEvidenceState::Unverified(UnverifiedMarkerProbeReason::NoUsableSourceSpan),
        "a missing source lookup is never reported as verified absence"
    );
}

#[test]
fn obligation_marker_evidence_uses_only_contract_carrying_raw_calls() {
    let (artifact, graph, owner) = marker_evidence_fixture();
    let invocation = graph
        .invocation_for_raw_call(owner, CallId::new(0))
        .expect("recorded source invocation");

    assert_eq!(
        obligation_marker_evidence(
            &artifact,
            &graph,
            Some(invocation),
            [CallId::new(0)],
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        Some(MarkerEvidenceState::VerifiedAbsent),
        "a marker on a grouped sibling must not become source evidence"
    );
    assert_eq!(
        obligation_marker_evidence(
            &artifact,
            &graph,
            graph.invocation_for_raw_call(owner, CallId::new(1)),
            [CallId::new(1)],
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        Some(MarkerEvidenceState::Present),
        "the raw branch carrying the marker retains its evidence"
    );
    assert_eq!(
        obligation_marker_evidence(
            &artifact,
            &graph,
            Some(invocation),
            [CallId::new(0)],
            annotation_kind::<Safety>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        Some(MarkerEvidenceState::Unverified(
            UnverifiedMarkerProbeReason::SourceUnavailable
        ))
    );
    assert_eq!(
        obligation_marker_evidence(
            &artifact,
            &graph,
            None,
            [],
            annotation_kind::<Panic>(AnnotationRole::Justification),
            AnnotationProbingFact::SourceCallsite,
        ),
        None,
        "comment states without a source invocation carry no marker evidence"
    );
}

#[test]
fn one_exact_projection_contract_does_not_suppress_its_sibling() {
    let generic_caller = stable_function(0);
    let first_caller = exact_function(generic_caller, 1);
    let second_caller = exact_function(generic_caller, 2);
    let first_target = stable_function(3);
    let second_target = stable_function(4);
    let range = SourceRangeFact {
        file: SourceFileId::new("source-1"),
        byte_start: 10,
        byte_end: 20,
    };
    let mut first_call = call(0, target(first_target, "sample::First::run"));
    mark_safety_invocation(&mut first_call);
    first_call.source_range = Some(range.clone());
    first_call.expanded_range = Some(range.clone());
    let mut second_call = call(0, target(second_target, "sample::Second::run"));
    mark_safety_invocation(&mut second_call);
    second_call.source_range = Some(range.clone());
    second_call.expanded_range = Some(range);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                first_caller,
                "sample::wrapper::<First>",
                vec![first_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                second_caller,
                "sample::wrapper::<Second>",
                vec![second_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                first_target,
                "sample::First::run",
                Vec::new(),
                Vec::new(),
                vec![marker(
                    0,
                    annotation_kind::<Safety>(AnnotationRole::Contract),
                    AnnotationTargetFact::Function(first_target),
                )],
                Vec::new(),
            ),
            body(
                second_target,
                "sample::Second::run",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        vec![SourceFileFact {
            logical_path: None,
            id: SourceFileId::new("source-1"),
            filename: String::from("src/lib.rs"),
            content_hash: String::from("sha256:0123456789abcdef"),
            byte_len: 100,
        }],
    )
    .expect("valid exact projection fixture");
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let first = graph
        .invocation_for_raw_call(first_caller, CallId::new(0))
        .expect("first invocation");
    let second = graph
        .invocation_for_raw_call(second_caller, CallId::new(0))
        .expect("second invocation");
    let config = crate::config::test_config();
    let namespaces = artifact.definition_namespace_index();
    let (safety, _) = probe_concrete_effect_for::<Safety>(
        &artifact,
        &graph,
        &annotations,
        &namespaces,
        config.effect("safety"),
    )
    .expect("safety effect");

    assert!(invocation_source_has_contract(
        &graph,
        &annotations,
        safety.invocation_source(first).unwrap(),
        &ReportEffect::Safety.key(),
    ));
    assert!(!invocation_source_has_contract(
        &graph,
        &annotations,
        safety.invocation_source(second).unwrap(),
        &ReportEffect::Safety.key(),
    ));
}

#[test]
fn grouped_panic_sink_uses_its_matched_declaration_branch() {
    let root = stable_function(10);
    let contracted = stable_function(11);
    let sink = stable_function(12);
    let mut sink_call = indirect_call(
        1,
        0,
        bodyless_declaration(sink, "sink::panic", FunctionContractsFact::default()),
    );
    mark_panic_invocation(&mut sink_call);
    sink_call.call_site = CallSiteId::new(0);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![call(0, target(contracted, "sample::contracted")), sink_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                contracted,
                "sample::contracted",
                Vec::new(),
                Vec::new(),
                vec![marker(
                    0,
                    annotation_kind::<Panic>(AnnotationRole::Contract),
                    AnnotationTargetFact::Function(contracted),
                )],
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("grouped panic sink artifact");
    let config = crate::config::test_config();

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");
    let sinks = reports[0]
        .findings
        .iter()
        .filter(|finding| {
            finding.effect.justification == "PANIC"
                && matches!(finding.kind, InterpretedFindingKind::Invocation { .. })
        })
        .collect::<Vec<_>>();

    assert_eq!(sinks.len(), 1);
    assert_eq!(
        sinks[0].callee.as_ref().map(|callee| callee.path.as_str()),
        Some("sink::panic")
    );
}

#[test]
fn grouped_unsafe_call_uses_its_actual_unsafe_branch() {
    let root = stable_function(20);
    let contracted_safe = stable_function(21);
    let mut unsafe_pointer = call(
        1,
        CallTargetFact::OpaqueBoundary {
            description: String::from("unresolved unsafe function pointer"),
            target: None,
        },
    );
    unsafe_pointer.call_site = CallSiteId::new(0);
    unsafe_pointer.kind = CallKindFact::IndirectCall;
    unsafe_pointer.indirect_kind = Some(IndirectCallKindFact::FunctionPointer);
    mark_safety_invocation(&mut unsafe_pointer);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![
                    call(0, target(contracted_safe, "sample::contracted_safe")),
                    unsafe_pointer,
                ],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                contracted_safe,
                "sample::contracted_safe",
                Vec::new(),
                Vec::new(),
                vec![marker(
                    0,
                    annotation_kind::<Safety>(AnnotationRole::Contract),
                    AnnotationTargetFact::Function(contracted_safe),
                )],
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("grouped unsafe call artifact");
    let config = crate::config::test_from_manifest_str(
        "[safety.coverage]\nunresolved-call-target = \"warn\"",
    )
    .expect("unresolved safety coverage configuration");

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");
    let unsafe_calls = reports[0]
        .findings
        .iter()
        .filter(|finding| {
            finding.effect.justification == "SAFETY"
                && matches!(finding.kind, InterpretedFindingKind::Invocation { .. })
        })
        .collect::<Vec<_>>();

    assert_eq!(unsafe_calls.len(), 1);
    assert_eq!(
        unsafe_calls[0]
            .callee
            .as_ref()
            .map(|target| target.path.as_str()),
        Some("opaque function pointer")
    );
    assert_eq!(
        reports[0]
            .findings
            .iter()
            .filter(|finding| matches!(
                finding.kind,
                InterpretedFindingKind::UnresolvedCallTarget { .. }
            ) && finding.effect.key == ReportEffect::Safety.key())
            .count(),
        1,
        "the unsafe signature is a local SafetyEffect source, but it does not make the unknown implementation complete"
    );
}

#[test]
fn grouped_panic_marker_ambiguity_uses_the_actual_sink_branch() {
    let root = stable_function(30);
    let nonsink = stable_function(31);
    let sink = stable_function(32);
    let mut sink_call = indirect_call(
        1,
        0,
        bodyless_declaration(sink, "sink::panic", FunctionContractsFact::default()),
    );
    mark_panic_invocation(&mut sink_call);
    sink_call.call_site = CallSiteId::new(0);
    let compiler_assert = EffectFact {
        marker_anchor_ranges: Vec::new(),
        id: EffectId::new(0),
        effect: EffectKey::new("panic"),
        effect_group: None,
        source_range: None,
        expanded_range: None,
        macro_expansions: vec![
            MacroExpansionFact {
                macro_def: stable_function(33).def_path_hash,
                display_path: String::from("sample::outer_assert"),
                source_range: None,
            },
            MacroExpansionFact {
                macro_def: stable_function(34).def_path_hash,
                display_path: String::from("sample::inner_assert"),
                source_range: None,
            },
        ],
        kind: EffectKind::new("bounds-check"),
    };
    let artifact = ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![call(0, target(nonsink, "sample::nonsink")), sink_call],
                vec![compiler_assert],
                vec![
                    shared_justification_marker(
                        0,
                        "shared-panic-marker",
                        annotation_kind::<Panic>(AnnotationRole::Justification),
                        AnnotationTargetFact::Call(CallId::new(1)),
                    ),
                    shared_justification_marker(
                        1,
                        "shared-panic-marker",
                        annotation_kind::<Panic>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(0)),
                    ),
                ],
                Vec::new(),
            ),
            body(
                nonsink,
                "sample::nonsink",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("grouped panic marker artifact");
    let config = crate::config::test_config();

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");
    let ambiguity = reports[0]
        .findings
        .iter()
        .find(|finding| matches!(finding.kind, InterpretedFindingKind::AmbiguousMarker { .. }))
        .unwrap_or_else(|| panic!("ambiguous panic marker: {:#?}", reports[0].findings));
    assert!(matches!(
        ambiguity.kind,
        InterpretedFindingKind::AmbiguousMarker {
            justification_count: 1,
            ref effects
        } if effects.len() == 2
    ));
    let source = ambiguity.sites.source.as_ref().expect("source trace step");

    assert_eq!(source.call, CallId::new(1));
    assert_eq!(source.target_path.as_deref(), Some("sink::panic"));
}

#[test]
fn grouped_safety_marker_uses_actual_branch_group_and_source_trace() {
    let root = stable_function(40);
    let safe = stable_function(41);
    let unsafe_target = stable_function(42);
    let mut unsafe_call = call(1, target(unsafe_target, "sample::unsafe_target"));
    unsafe_call.call_site = CallSiteId::new(0);
    unsafe_call.effect_group = Some(EffectGroupId::new(1));
    mark_safety_invocation(&mut unsafe_call);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![call(0, target(safe, "sample::safe")), unsafe_call],
                vec![
                    unsafe_operation_with_provenance(0, 1, 43),
                    unsafe_operation_with_provenance(1, 2, 45),
                ],
                vec![
                    shared_justification_marker(
                        0,
                        "shared-safety-marker",
                        annotation_kind::<Safety>(AnnotationRole::Justification),
                        AnnotationTargetFact::Call(CallId::new(1)),
                    ),
                    shared_justification_marker(
                        1,
                        "shared-safety-marker",
                        annotation_kind::<Safety>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(0)),
                    ),
                    shared_justification_marker(
                        2,
                        "shared-safety-marker",
                        annotation_kind::<Safety>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(1)),
                    ),
                ],
                Vec::new(),
            ),
            body(
                safe,
                "sample::safe",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                unsafe_target,
                "sample::unsafe_target",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("grouped safety marker artifact");

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &crate::config::test_config(),
    )
    .expect("effect report");
    let ambiguity = reports[0]
        .findings
        .iter()
        .find(|finding| matches!(finding.kind, InterpretedFindingKind::AmbiguousMarker { .. }))
        .unwrap_or_else(|| panic!("ambiguous safety marker: {:#?}", reports[0].findings));
    assert!(matches!(
        ambiguity.kind,
        InterpretedFindingKind::AmbiguousMarker {
            justification_count: 1,
            ref effects
        } if effects.len() == 2
    ));
    let source = ambiguity.sites.source.as_ref().expect("source trace step");

    assert_eq!(source.call, CallId::new(1));
    assert_eq!(source.target_path.as_deref(), Some("sample::unsafe_target"));
}

fn sibling_obligation_artifact(root: FunctionId, wrapper: FunctionId) -> ArtifactFacts {
    let checked = stable_function(603);
    let site = |id, function, path| {
        let mut edge = call(id, target(function, path));
        edge.call_site = CallSiteId::new(id);
        edge.effect_group = Some(EffectGroupId::new(id));
        edge.source_range = Some(SourceRangeFact {
            file: SourceFileId::new("calls"),
            byte_start: u64::from(id) * 10,
            byte_end: u64::from(id) * 10 + 1,
        });
        edge
    };
    let justify = |id, requirements: &[&str]| {
        let mut comment = marker(
            id,
            annotation_kind::<Safety>(AnnotationRole::Justification),
            AnnotationTargetFact::Call(CallId::new(id)),
        );
        comment.satisfactions = requirements
            .iter()
            .map(|name| AnnotationSatisfactionFact {
                requirement: Some((*name).into()),
                reason: "checked here".into(),
                structural_path: None,
            })
            .collect();
        comment
    };
    let mut contract = marker(
        0,
        annotation_kind::<Safety>(AnnotationRole::Contract),
        AnnotationTargetFact::Function(checked),
    );
    contract.requirements = ["alignment", "length"]
        .into_iter()
        .map(|name| crate::artifact::ContractRequirementFact {
            name: name.into(),
            condition: name.into(),
            structural_path: vec![],
            source_range: None,
        })
        .collect();
    let mut outer: Vec<_> = (0..4)
        .map(|id| site(id, wrapper, "sample::wrapper"))
        .collect();
    outer[3].callback_boundary = Some(crate::artifact::CallbackBoundary::Unknown);
    ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                outer,
                vec![],
                vec![justify(2, &["alignment"])],
                vec![],
            ),
            body(
                wrapper,
                "sample::wrapper",
                (0..4)
                    .map(|id| site(id, checked, "sample::checked"))
                    .collect(),
                vec![],
                vec![
                    justify(0, &["length"]),
                    justify(1, &["length"]),
                    justify(2, &["alignment"]),
                    justify(3, &["length", "alignment"]),
                ],
                vec![],
            ),
            body(
                checked,
                "sample::checked",
                vec![],
                vec![],
                vec![contract],
                vec![],
            ),
        ],
        vec![SourceFileFact {
            logical_path: None,
            id: SourceFileId::new("calls"),
            filename: "src/lib.rs".into(),
            content_hash: "sha256:0123456789abcdef".into(),
            byte_len: 100,
        }],
    )
    .unwrap()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the graph fixture and its assertions together"
)]
fn sibling_obligations_retain_each_reportable_call_pair() {
    use crate::trace::RootRoutes;

    let root = stable_function(601);
    let wrapper = stable_function(602);
    let artifact = sibling_obligation_artifact(root, wrapper);
    let graph = graph_for_all_bodies(&artifact).unwrap();
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
    let config = crate::config::test_config();
    let (concrete, boundaries) = probe_concrete_effect_for::<Safety>(
        &artifact,
        &graph,
        &annotations,
        &artifact.definition_namespace_index(),
        config.effect("safety"),
    )
    .unwrap();
    let key = ReportEffect::Safety.key();
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        crate::config::EffectDocMatching::Exact,
        [(key.clone(), &boundaries)],
    );
    let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
    let root_id = graph.function(root).unwrap();
    let routes = RootRoutes::new(&graph, &[root_id]);
    let trace = crate::trace::trace_effect(&graph, &tracked, &key, &routes);
    assert_eq!(trace.unknown().count(), 0);
    let wrapper_id = graph.function(wrapper).unwrap();
    let seeded: Vec<_> = trace
        .nodes()
        .filter(|node| node.function() == wrapper_id)
        .map(|node| {
            let site = node.sites.source.expect("original call");
            let state = node.state();
            assert_eq!(
                *node.origin(),
                super::TrackedOrigin::DocumentedInvocation {
                    contract: state.contract().unwrap(),
                    invocation: site.edge,
                }
            );
            (
                graph.invocation(site.edge).edge().id.index(),
                state.remaining().collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(seeded, [(0, vec![0]), (1, vec![0]), (2, vec![1])]);
    let satisfied = graph
        .invocation_for_raw_call(wrapper, CallId::new(3))
        .unwrap();
    let completion = trace.handled().find(|handled| {
        matches!(handled.site(), crate::trace::TerminationSite::Invocation { invocation, .. } if *invocation == satisfied)
    }).expect("fully justified at the original call");
    assert!(completion.node().is_none());
    let uses = &trace.obligation_markers;
    let upstream = graph.invocation_for_raw_call(root, CallId::new(2)).unwrap();
    let sources: Vec<_> = uses
        .iter()
        .filter(|usage| usage.invocation() == upstream)
        .flat_map(crate::effects::obligation::ObligationMarkerUse::source_calls)
        .collect();
    assert_eq!(sources, [CallId::new(0), CallId::new(1)]);

    let findings = super::active_node_findings(
        &artifact,
        &graph,
        &annotations,
        &EffectMetadata::of::<Safety>(),
        &tracked,
        &trace,
        super::ActiveRootNodeIndex::new(&trace, graph.function_count()).nodes(root_id),
        &InterpretationRoot {
            function: root,
            path: "sample::root".into(),
            kind: ReportRootKind::Concrete,
        },
        AnnotationProbingFact::SourceCallsite,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        None,
        &mut super::SiteRenderer::default(),
    )
    .obligations;
    check_sibling_finding_paths(findings);

    let routes = RootRoutes::new(&graph, &[root_id, wrapper_id]);
    let trace = crate::trace::trace_effect(&graph, &tracked, &key, &routes);
    let mut uses = trace
        .obligation_markers
        .iter()
        .filter(|usage| usage.invocation() == satisfied);
    let usage = uses.next().expect("originating marker");
    assert!(
        uses.next().is_none(),
        "the shared seed records its evidence once"
    );
    let crate::effects::obligation::MarkerContext::OriginatingCall { target } = usage.context
    else {
        panic!("expected evidence captured during seeding");
    };
    assert!(
        graph
            .invocation(satisfied)
            .function_targets()
            .any(|callee| callee == target)
    );
}

fn check_sibling_finding_paths(findings: Vec<InterpretedFinding>) {
    let mut paths = Vec::new();
    for finding in findings {
        let outer = finding.sites.sink.as_ref().expect("root invocation");
        let inner = finding.sites.source.as_ref().expect("contract invocation");
        assert_eq!(
            finding.source_range.as_ref().unwrap().byte_start,
            u64::from(inner.call.index()) * 10
        );
        let remaining = if inner.call == CallId::new(2) {
            "length"
        } else {
            "alignment"
        };
        assert_eq!(finding.missing_requirements[0].name, remaining);
        paths.push((outer.call.index(), inner.call.index()));
    }
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            (0, 0),
            (0, 1),
            (0, 2),
            (1, 0),
            (1, 1),
            (1, 2),
            (2, 2),
            (3, 0),
            (3, 1),
            (3, 2)
        ]
    );
}

fn grouped_comment_claim_artifact(root: FunctionId, obligation: FunctionId) -> ArtifactFacts {
    let mut first_call = call(0, target(obligation, "sample::safe_obligation"));
    first_call.effect_group = Some(EffectGroupId::new(1));
    let mut second_call = call(1, target(obligation, "sample::safe_obligation"));
    second_call.effect_group = Some(EffectGroupId::new(1));
    let mut first_marker = shared_justification_marker(
        0,
        "shared-contract-marker",
        annotation_kind::<Safety>(AnnotationRole::Justification),
        AnnotationTargetFact::Call(CallId::new(0)),
    );
    first_marker.satisfactions[0].requirement = Some(String::from("initialized"));
    let mut second_marker = shared_justification_marker(
        1,
        "shared-contract-marker",
        annotation_kind::<Safety>(AnnotationRole::Justification),
        AnnotationTargetFact::Call(CallId::new(1)),
    );
    second_marker.satisfactions[0].requirement = Some(String::from("initialized"));
    let mut contract = marker(
        2,
        annotation_kind::<Safety>(AnnotationRole::Contract),
        AnnotationTargetFact::Function(obligation),
    );
    contract.requirements = vec![
        crate::artifact::ContractRequirementFact {
            name: String::from("initialized"),
            condition: String::from("state must be initialized"),
            structural_path: vec![0],
            source_range: None,
        },
        crate::artifact::ContractRequirementFact {
            name: String::from("exclusive"),
            condition: String::from("access must be exclusive"),
            structural_path: vec![1],
            source_range: None,
        },
    ];
    ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![first_call, second_call],
                Vec::new(),
                vec![first_marker, second_marker],
                Vec::new(),
            ),
            body(
                obligation,
                "sample::safe_obligation",
                Vec::new(),
                Vec::new(),
                vec![contract],
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("grouped safety contract artifact")
}

#[test]
fn operation_and_contract_at_one_call_discharge_their_own_requirements() {
    use crate::config::EffectDocMatching;
    let caller = stable_function(47);
    let mut artifact = grouped_comment_claim_artifact(caller, stable_function(48));
    let body = artifact
        .functions
        .iter_mut()
        .find(|body| body.function == caller)
        .unwrap();
    body.calls.truncate(1);
    body.markers.truncate(1);
    mark_safety_invocation(&mut body.calls[0]);

    let graph = graph_for_all_bodies(&artifact).unwrap();
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
    let config = crate::config::test_config();
    let (concrete, boundaries) = probe_concrete_effect_for::<Safety>(
        &artifact,
        &graph,
        &annotations,
        &artifact.definition_namespace_index(),
        config.effect("safety"),
    )
    .unwrap();
    let key = ReportEffect::Safety.key();
    let routes = crate::trace::RootRoutes::new(&graph, &[graph.function(caller).unwrap()]);
    let invocation = graph
        .invocation_for_raw_call(caller, CallId::new(0))
        .unwrap();
    for matching in [
        EffectDocMatching::Exact,
        EffectDocMatching::AnyJustification,
    ] {
        let obligations = super::ObligationTracker::probe(
            &graph,
            &annotations,
            matching,
            [(key.clone(), &boundaries)],
        );
        let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
        let trace = crate::trace::trace_effect(&graph, &tracked, &key, &routes);
        let marker = trace.obligation_markers.as_slice();
        assert_eq!(marker.len(), 1);
        assert_eq!(marker[0].source_invocation(), invocation);
        let reason = super::TrackedTermination::Justification(marker[0].annotation());
        let operation =
            super::TrackedOrigin::Concrete(crate::effects::concrete::ConcreteSource::Invocation {
                invocation,
            });
        assert!(
            trace
                .handled()
                .any(|stop| stop.origin() == &operation && stop.termination() == &reason)
        );
        if matching == EffectDocMatching::Exact {
            let escaped: Vec<_> = trace.escaped().collect();
            assert_eq!(escaped.len(), 1);
            let (origin, node) = escaped[0];
            assert!(
                matches!(origin, super::TrackedOrigin::DocumentedInvocation { invocation: edge, .. } if *edge == invocation)
            );
            assert_eq!(
                trace
                    .node(node)
                    .unwrap()
                    .state()
                    .remaining()
                    .collect::<Vec<_>>(),
                [1]
            );
        } else {
            assert_eq!(trace.escaped().len(), 0);
            assert!(trace.handled().any(|stop| matches!(stop.origin(), super::TrackedOrigin::DocumentedInvocation { invocation: edge, .. } if *edge == invocation) && stop.termination() == &reason));
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one fixture exercises grouped marker paths"
)]
fn grouped_comment_marker_claims_each_relevant_contract_branch() {
    let root = stable_function(47);
    let artifact = grouped_comment_claim_artifact(root, stable_function(48));

    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let config = crate::config::test_config();
    let namespaces = artifact.definition_namespace_index();
    let (panic, panic_boundaries) = probe_concrete_effect_for::<Panic>(
        &artifact,
        &graph,
        &annotations,
        &namespaces,
        config.effect("panic"),
    )
    .expect("panic effect");
    let (safety, safety_boundaries) = probe_concrete_effect_for::<Safety>(
        &artifact,
        &graph,
        &annotations,
        &namespaces,
        config.effect("safety"),
    )
    .expect("safety effect");
    let comments = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [
            (super::ReportEffect::Panic.key(), &panic_boundaries),
            (super::ReportEffect::Safety.key(), &safety_boundaries),
        ],
    );
    let panic_key = super::ReportEffect::Panic.key();
    let safety_key = super::ReportEffect::Safety.key();
    let policies = std::collections::BTreeMap::from([
        (panic_key.clone(), panic_boundaries),
        (safety_key.clone(), safety_boundaries),
    ]);
    let concrete_effects = std::collections::BTreeMap::from([
        (panic_key.clone(), panic),
        (safety_key.clone(), safety),
    ]);
    let tracked_effects = concrete_effects
        .iter()
        .map(|(effect, concrete)| {
            (
                effect.clone(),
                super::TrackedEffect::new(concrete, &comments, &policies[effect]),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let traces = tracked_effects
        .iter()
        .map(|(effect, tracked)| {
            (
                effect.clone(),
                crate::trace::trace_effect(
                    &graph,
                    tracked,
                    effect,
                    &crate::trace::RootRoutes::new(
                        &graph,
                        &[graph.function(root).expect("root function")],
                    ),
                ),
            )
        })
        .collect::<std::collections::BTreeMap<_, super::EffectTrace>>();
    let safety_trace = traces.get(&safety_key).expect("safety trace");
    let uses = &safety_trace.obligation_markers;
    assert_eq!(
        comments.contract_count(&super::ReportEffect::Safety.key()),
        1
    );
    let calls: Vec<_> = uses
        .iter()
        .map(|usage| usage.source_calls().collect::<Vec<_>>())
        .collect();
    assert_eq!(calls, [vec![CallId::new(0)], vec![CallId::new(1)]]);
    let claims = super::collect_marker_claims(
        &artifact,
        &graph,
        &annotations,
        &concrete_effects,
        &traces,
        &tracked_effects.keys().cloned().collect(),
    );
    assert_eq!(
        claims.values().next().map(std::collections::BTreeMap::len),
        Some(2),
        "claims: {claims:#?}",
    );
    let root_function = graph.function(root).expect("root function");
    let ambiguities = super::marker_ambiguities(
        &artifact,
        &graph,
        &annotations,
        &concrete_effects,
        &traces,
        &tracked_effects,
        &claims,
        &[EffectMetadata::of::<Safety>()],
        root_function,
        &mut super::SiteRenderer::default(),
    );

    assert!(matches!(
        ambiguities.as_slice(),
        [InterpretedFinding {
            kind: InterpretedFindingKind::AmbiguousMarker {
                justification_count: 1,
                effects
            },
            ..
        }] if effects.len() == 2
    ));
}

fn trusted_safety_marker_artifact(root: FunctionId, trusted: FunctionId) -> ArtifactFacts {
    let mut trusted_body = body(
        trusted,
        "trusted::api",
        Vec::new(),
        vec![
            unsafe_operation_with_provenance(0, 1, 52),
            unsafe_operation_with_provenance(1, 2, 54),
        ],
        vec![
            shared_justification_marker(
                0,
                "trusted-shared-safety-marker",
                annotation_kind::<Safety>(AnnotationRole::Justification),
                AnnotationTargetFact::Effect(EffectId::new(0)),
            ),
            shared_justification_marker(
                1,
                "trusted-shared-safety-marker",
                annotation_kind::<Safety>(AnnotationRole::Justification),
                AnnotationTargetFact::Effect(EffectId::new(1)),
            ),
            marker(
                2,
                annotation_kind::<Safety>(AnnotationRole::Contract),
                AnnotationTargetFact::Function(trusted),
            ),
        ],
        Vec::new(),
    );
    trusted_body
        .attributes
        .namespace_candidates
        .push(String::from("trusted"));
    ArtifactFacts::new(
        vec![
            body(
                root,
                "sample::root",
                vec![call(0, target(trusted, "trusted::api"))],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            trusted_body,
        ],
        Vec::new(),
    )
    .expect("trusted safety marker artifact")
}

#[test]
fn trusted_safety_boundary_hides_internal_marker_ambiguity_but_exports_its_contract() {
    let root = stable_function(50);
    let trusted = stable_function(51);
    let artifact = trusted_safety_marker_artifact(root, trusted);
    let roots = [InterpretationRoot {
        function: root,
        path: String::from("sample::root"),
        kind: ReportRootKind::Concrete,
    }];
    let untrusted_config =
        crate::config::test_from_manifest_str("[analysis]\nmarker-probing = \"source-callsite\"")
            .expect("source-callsite marker configuration");
    let untrusted_reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &roots,
        &untrusted_config,
    )
    .expect("untrusted effect report");
    assert!(untrusted_reports[0].findings.iter().any(|finding| {
        matches!(
            finding.kind,
            InterpretedFindingKind::AmbiguousMarker {
                justification_count: 1,
                ref effects
            } if effects.len() == 2
        )
    }));

    let config = crate::config::test_from_manifest_str(
        r#"
                [analysis]
                marker-probing = "source-callsite"

                [safety]
                trusted-boundary-namespaces = ["trusted"]
            "#,
    )
    .expect("trusted safety boundary configuration");

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &roots,
        &config,
    )
    .expect("effect report");
    let findings = &reports[0].findings;

    assert!(
        findings
            .iter()
            .all(|finding| !matches!(finding.kind, InterpretedFindingKind::AmbiguousMarker { .. })),
        "trusted implementation details must not project marker ambiguity: {findings:#?}",
    );
    let surface = findings
        .iter()
        .filter(|finding| {
            finding.effect.justification == "SAFETY"
                && matches!(finding.kind, InterpretedFindingKind::DocumentedObligation)
                && finding
                    .callee
                    .as_ref()
                    .is_some_and(|target| target.path == "trusted::api")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        surface.len(),
        1,
        "the trusted API's own # Safety contract must remain visible: {findings:#?}",
    );
}

#[test]
fn managed_callback_missing_body_crosses_trusted_boundary() {
    let root = function_in_crate(1, 1);
    let callback = function_in_crate(1, 2);
    let consumer = function_in_crate(2, 1);
    let declaration = function_in_crate(2, 2);
    let mut callback_call = call(0, target(callback, "app::callback"));
    let CallTargetFact::Function(surface) = target(declaration, "trusted::Callback::call") else {
        unreachable!();
    };
    callback_call.declaration_target = Some(surface);
    let local = ArtifactFacts::new(
        vec![body(
            root,
            "app::root",
            vec![call(0, target(consumer, "trusted::consume"))],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
        Vec::new(),
    )
    .expect("local callback fixture");
    let dependencies = loaded_dependency(
        2,
        ArtifactFacts::new(
            vec![body(
                consumer,
                "trusted::consume",
                vec![callback_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )],
            Vec::new(),
        )
        .expect("trusted consumer fixture"),
    );
    let reports = trace_workspace(
        &local,
        1,
        &dependencies,
        &[InterpretationRoot {
            function: root,
            path: String::from("app::root"),
            kind: ReportRootKind::Concrete,
        }],
        &trusted_declaration_config(),
    )
    .expect("callback missing-body report");
    assert_eq!(
        missing_body_targets(completeness_for(&reports[0], ReportEffect::Panic)),
        [callback]
    );
    assert_eq!(
        missing_body_targets(completeness_for(&reports[0], ReportEffect::Safety)),
        [callback]
    );
}

#[test]
fn managed_missing_bodies_are_report_root_scoped() {
    let local_stable_crate_id = 1;
    let dependency_stable_crate_id = 2;
    let root = function_in_crate(local_stable_crate_id, 1);
    let unrelated_root = function_in_crate(local_stable_crate_id, 2);
    let local_missing = function_in_crate(local_stable_crate_id, 3);
    let unreachable_caller = function_in_crate(local_stable_crate_id, 4);
    let unreachable_missing = function_in_crate(local_stable_crate_id, 5);
    let dependency_missing = function_in_crate(dependency_stable_crate_id, 1);
    let unmanaged_missing = function_in_crate(3, 1);
    let mut local_call = call(0, target(local_missing, "app::local_missing"));
    local_call.call_site = CallSiteId::new(0);
    let mut dependency_call = call(1, target(dependency_missing, "dependency::missing"));
    dependency_call.call_site = CallSiteId::new(1);
    let mut unmanaged_call = call(2, target(unmanaged_missing, "core::unmanaged"));
    unmanaged_call.call_site = CallSiteId::new(2);
    let local = ArtifactFacts::new(
        vec![
            body(
                root,
                "app::root",
                vec![local_call, dependency_call, unmanaged_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                unrelated_root,
                "app::unrelated_root",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                unreachable_caller,
                "app::unreachable_caller",
                vec![call(
                    0,
                    target(unreachable_missing, "app::unreachable_missing"),
                )],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("managed missing-body fixture");
    let dependencies = loaded_dependency(
        dependency_stable_crate_id,
        ArtifactFacts::new(Vec::new(), Vec::new()).expect("empty dependency facts"),
    );

    let reports = trace_workspace(
        &local,
        local_stable_crate_id,
        &dependencies,
        &[
            InterpretationRoot {
                function: root,
                path: String::from("app::root"),
                kind: ReportRootKind::Concrete,
            },
            InterpretationRoot {
                function: unrelated_root,
                path: String::from("app::unrelated_root"),
                kind: ReportRootKind::Concrete,
            },
        ],
        &crate::config::test_config(),
    )
    .expect("effect report");

    let root_report = &reports[0];
    assert_eq!(
        missing_body_targets(completeness_for(root_report, ReportEffect::Panic)),
        [local_missing, dependency_missing]
    );
    assert_eq!(
        missing_body_targets(completeness_for(root_report, ReportEffect::Safety)),
        [local_missing, dependency_missing]
    );
    for reason in completeness_for(root_report, ReportEffect::Panic)
        .reasons
        .iter()
        .chain(&completeness_for(root_report, ReportEffect::Safety).reasons)
    {
        let IncompleteReason::MissingBody {
            function, sites, ..
        } = reason;
        assert_eq!(
            sites.source.as_ref().and_then(|site| site.target),
            Some(*function)
        );
    }
    assert!(completeness_for(&reports[1], ReportEffect::Panic).complete);
    assert!(completeness_for(&reports[1], ReportEffect::Safety).complete);
}

#[test]
fn consumer_overlay_is_complete_for_panic_but_not_definition_site_safety() {
    let local_stable_crate_id = 1;
    let dependency_stable_crate_id = 2;
    let root = function_in_crate(local_stable_crate_id, 1);
    let overlay_definition = function_in_crate(dependency_stable_crate_id, 1);
    let overlay = exact_function(overlay_definition, 10);
    let defining_generic = function_in_crate(dependency_stable_crate_id, 2);
    let exact_with_fallback = exact_function(defining_generic, 11);
    let mut overlay_body = body(
        overlay,
        "dependency::overlay::<App>",
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    overlay_body.provenance = FunctionFactProvenance::ConsumerInstantiation {
        consumer_stable_crate_id: local_stable_crate_id,
    };
    let local = ArtifactFacts::new(
        vec![
            body(
                root,
                "app::root",
                vec![
                    call(0, target(overlay, "dependency::overlay::<App>")),
                    call(1, target(exact_with_fallback, "dependency::generic::<App>")),
                ],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            overlay_body,
        ],
        Vec::new(),
    )
    .expect("consumer overlay fixture");
    let dependencies = loaded_dependency(
        dependency_stable_crate_id,
        ArtifactFacts::new(
            vec![body(
                defining_generic,
                "dependency::generic",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )],
            Vec::new(),
        )
        .expect("defining dependency facts"),
    );

    let reports = trace_workspace(
        &local,
        local_stable_crate_id,
        &dependencies,
        &[InterpretationRoot {
            function: root,
            path: String::from("app::root"),
            kind: ReportRootKind::Concrete,
        }],
        &crate::config::test_config(),
    )
    .expect("effect report");

    assert!(completeness_for(&reports[0], ReportEffect::Panic).complete);
    assert_eq!(
        missing_body_targets(completeness_for(&reports[0], ReportEffect::Safety)),
        [overlay]
    );
}

#[test]
fn registered_passes_determine_missing_body_completeness_for_new_effects() {
    let root = function_in_crate(1, 1);
    let definition = function_in_crate(2, 1);
    let overlay = exact_function(definition, 10);
    let mut overlay_body = body(
        overlay,
        "dependency::overlay::<App>",
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    overlay_body.provenance = FunctionFactProvenance::ConsumerInstantiation {
        consumer_stable_crate_id: 1,
    };
    let local = ArtifactFacts::new(
        vec![
            body(
                root,
                "app::root",
                vec![call(0, target(overlay, "dependency::overlay::<App>"))],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            overlay_body,
        ],
        Vec::new(),
    )
    .expect("consumer overlay fixture");
    let dependencies = loaded_dependency(
        2,
        ArtifactFacts::new(Vec::new(), Vec::new()).expect("empty dependency facts"),
    );
    let config = crate::config::test_config();
    let effects = [
        effect::<Allocation>(config.effect("panic")),
        effect::<SourceAllocation>(config.effect("panic")),
    ];
    let cli_effects = effects.iter().map(|effect| effect.key().clone()).collect();
    let reports = super::trace_selected_workspace(
        &local,
        1,
        &dependencies,
        &std::collections::BTreeMap::new(),
        &[InterpretationRoot {
            function: root,
            path: String::from("app::root"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
        &crate::source_overrides::ResolvedSourceOverrides::default(),
        &effects,
        &cli_effects,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
        None,
        |_| true,
    )
    .expect("effect report");

    assert!(reports[0].completeness.effects[&EffectKey::new("allocation")].complete);
    assert_eq!(
        missing_body_targets(
            &reports[0].completeness.effects[&EffectKey::new("source-allocation")]
        ),
        [overlay]
    );
}

#[test]
fn trusted_boundary_filters_each_concrete_target_in_its_own_domain() {
    let local_stable_crate_id = 1;
    let dependency_stable_crate_id = 2;
    let root = function_in_crate(local_stable_crate_id, 1);
    let trusted_missing = function_in_crate(dependency_stable_crate_id, 1);
    let ignored_contracted_missing = function_in_crate(dependency_stable_crate_id, 2);
    let present = function_in_crate(dependency_stable_crate_id, 3);
    let mut contracted_target =
        match target(ignored_contracted_missing, "ignored::contracted_missing") {
            CallTargetFact::Function(target) => target,
            CallTargetFact::OpaqueBoundary { .. } => unreachable!("concrete target helper"),
        };
    contracted_target.contracts = effect_contracts(Some(whole_contract()), Some(whole_contract()));
    let local = ArtifactFacts::new(
        vec![body(
            root,
            "app::root",
            vec![
                call(0, target(trusted_missing, "visible::trusted_missing")),
                call(1, CallTargetFact::Function(contracted_target)),
                call(2, target(present, "dependency::present")),
            ],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
        Vec::new(),
    )
    .expect("multi-target missing-body fixture");
    let dependencies = loaded_dependency(
        dependency_stable_crate_id,
        ArtifactFacts::new(
            vec![body(
                present,
                "dependency::present",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )],
            Vec::new(),
        )
        .expect("dependency with one available target"),
    );
    let config = crate::config::test_from_manifest_str(
        r#"
                [panic]
                trusted-boundary-namespaces = ["visible::**"]
                ignored-namespaces = ["ignored::**"]
                [safety]
                ignored-namespaces = ["ignored::**"]
            "#,
    )
    .expect("domain-local trusted-boundary config");

    let reports = trace_workspace(
        &local,
        local_stable_crate_id,
        &dependencies,
        &[InterpretationRoot {
            function: root,
            path: String::from("app::root"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");

    assert_eq!(
        missing_body_targets(completeness_for(&reports[0], ReportEffect::Panic)),
        [ignored_contracted_missing],
        "ignored namespaces and ordinary contracts are not completeness boundaries"
    );
    assert_eq!(
        missing_body_targets(completeness_for(&reports[0], ReportEffect::Safety)),
        [trusted_missing, ignored_contracted_missing]
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the graph fixture and its assertions together"
)]
fn report_root_does_not_owe_or_duplicate_effective_trait_contracts() {
    let implementation = stable_function(0);
    let declaration = stable_function(1);
    let mut implementation_body = body(
        implementation,
        "sample::Impl::run",
        Vec::new(),
        vec![EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("bounds-check"),
        }],
        Vec::new(),
        Vec::new(),
    );
    implementation_body.attributes.is_unsafe = true;
    implementation_body.contract_declaration = Some(FunctionTargetFact {
        function: declaration,
        display_path: String::from("sample::Trait::run"),
        attributes: attributes("sample::Trait::run"),
        contracts: FunctionContractsFact::default(),
    });
    let artifact = ArtifactFacts::new(
        vec![
            implementation_body,
            body(
                declaration,
                "sample::Trait::run",
                Vec::new(),
                Vec::new(),
                vec![
                    marker(
                        0,
                        annotation_kind::<Panic>(AnnotationRole::Contract),
                        AnnotationTargetFact::Function(declaration),
                    ),
                    marker(
                        1,
                        annotation_kind::<Safety>(AnnotationRole::Contract),
                        AnnotationTargetFact::Function(declaration),
                    ),
                ],
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("effective trait contract artifact");
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let implementation_graph = graph.function(implementation).expect("implementation");
    assert_eq!(
        annotations
            .effective_contract(&graph, implementation_graph, &ReportEffect::Panic.key())
            .expect("effective panic contract")
            .owner(),
        declaration,
    );
    assert_eq!(
        annotations
            .effective_contract(&graph, implementation_graph, &ReportEffect::Safety.key())
            .expect("effective safety contract")
            .owner(),
        declaration,
    );
    let key = ReportEffect::Panic.key();
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        crate::config::test_config().analysis.effect_doc_matching,
        [(key.clone(), &super::EffectBoundaries::default())],
    );
    let contract = obligations
        .boundary_contract(implementation_graph, &key)
        .unwrap();
    assert_eq!(
        contract.annotation(),
        annotations
            .effective_contract(&graph, implementation_graph, &key)
            .unwrap()
            .id()
    );
    let mut config = crate::config::test_config();
    config.analysis.marker_probing = MarkerProbing::SourceCallsite;

    let reports = trace_workspace(
        &artifact,
        implementation.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: implementation,
            path: String::from("sample::Impl::run"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");

    assert!(
        reports[0].findings.is_empty(),
        "unexpected findings: {:#?}",
        reports[0].findings,
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one declaration-coverage matrix compares mixed contract, trust, ignore, sink, and duplicate raw-edge cases"
)]
fn every_desugared_declaration_requires_contract_or_boundary_coverage() {
    let cases = [
        (
            20,
            "other::Iterator::next",
            true,
            "other::IntoIterator::into_iter",
            1,
        ),
        (
            30,
            "other::Iterator::next",
            true,
            "trusted::IntoIterator::into_iter",
            0,
        ),
        (
            40,
            "other::Iterator::next",
            true,
            "ignored::IntoIterator::into_iter",
            0,
        ),
        (
            50,
            "other::Iterator::next",
            true,
            "sink::IntoIterator::into_iter",
            1,
        ),
        // A representative ignored edge must not hide its uncovered
        // sibling merely because rustc grouped them at one source site.
        (60, "ignored::Iterator::next", false, "other::uncovered", 1),
        // Each independently uncovered declaration needs its own action;
        // fixing one must not reveal a hidden sibling only on the next run.
        (70, "other::first", false, "other::second", 2),
    ];
    let mut bodies = cases
        .iter()
        .map(|(base, first_path, first_has_contract, second_path, _)| {
            desugared_declaration_body(*base, first_path, *first_has_contract, second_path)
        })
        .collect::<Vec<_>>();
    let repeated_body = bodies
        .iter_mut()
        .find(|body| body.function == stable_function(70))
        .expect("two-uncovered-declaration body");
    let mut repeated_first = repeated_body.calls[0].clone();
    repeated_first.id = CallId::new(2);
    repeated_body.calls.push(repeated_first);
    let artifact = ArtifactFacts::new(bodies, Vec::new()).expect("desugared declaration artifact");
    let config = crate::config::test_from_manifest_str(
        r#"
                [panic]
                trusted-boundary-namespaces = ["trusted::**"]
                ignored-namespaces = ["ignored::**"]
                [panic.coverage]
                unresolved-call-target = "warn"
            "#,
    )
    .expect("declaration coverage configuration");
    let roots = cases
        .iter()
        .map(|(base, _, _, _, _)| InterpretationRoot {
            function: stable_function(*base),
            path: format!("sample::root_{base}"),
            kind: ReportRootKind::Concrete,
        })
        .collect::<Vec<_>>();

    let reports = trace_workspace(
        &artifact,
        roots[0].function.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &roots,
        &config,
    )
    .expect("effect report");

    for (base, _, _, second_path, expected) in cases {
        assert_eq!(
            unresolved_panic_count(&reports, stable_function(base)),
            expected,
            "unexpected declaration coverage for {second_path}"
        );
    }

    let uncovered = reports
        .iter()
        .find(|report| report.root.function == stable_function(20))
        .expect("partially covered root report")
        .findings
        .iter()
        .find(|finding| {
            matches!(
                finding.kind,
                InterpretedFindingKind::UnresolvedCallTarget { .. }
            )
        })
        .expect("uncovered second declaration");
    assert_eq!(
        uncovered.callee.as_ref().map(|callee| callee.path.as_str()),
        Some("other::IntoIterator::into_iter")
    );
    assert_eq!(
        uncovered
            .sites
            .source
            .as_ref()
            .and_then(|step| step.target_path.as_deref()),
        Some("other::IntoIterator::into_iter")
    );
}

#[test]
fn covered_declaration_does_not_hide_targetless_unknown_sibling() {
    let root = stable_function(70);
    let declaration = stable_function(71);
    let contracts = effect_contracts(Some(whole_contract()), Some(whole_contract()));
    let artifact = ArtifactFacts::new(
        vec![body(
            root,
            "sample::root_70",
            vec![
                indirect_call(
                    0,
                    0,
                    bodyless_declaration(declaration, "other::covered", contracts),
                ),
                targetless_call(1, 0, "unresolved targetless sibling"),
            ],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
        Vec::new(),
    )
    .expect("covered declaration with targetless sibling artifact");
    let config = crate::config::test_from_manifest_str(
        r#"
                [panic.coverage]
                unresolved-call-target = "warn"
                [safety.coverage]
                unresolved-call-target = "warn"
            "#,
    )
    .expect("unresolved coverage configuration");

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root_70"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");
    let unresolved = reports[0]
        .findings
        .iter()
        .filter(|finding| {
            matches!(
                finding.kind,
                InterpretedFindingKind::UnresolvedCallTarget { .. }
            )
        })
        .collect::<Vec<_>>();

    assert_eq!(unresolved.len(), 2, "one finding per effect domain");
    for finding in unresolved {
        assert_eq!(finding.callee, None);
        assert_eq!(
            finding.sites.source.as_ref().map(|step| step.call),
            Some(CallId::new(1))
        );
        assert_eq!(
            finding
                .sites
                .source
                .as_ref()
                .and_then(|step| step.target_path.as_deref()),
            Some("indirect call through a function pointer")
        );
    }
}

#[test]
fn independent_declaration_surface_propagates_contracts_and_covers_targetless_call() {
    let root = stable_function(80);
    let declaration = stable_function(81);
    let mut declaration_attributes = attributes("sample::Callable::call");
    declaration_attributes.has_rust_body = false;
    let mut invocation = targetless_call(0, 0, "unresolved dynamic dispatch");
    invocation.declaration_target = Some(FunctionTargetFact {
        function: declaration,
        display_path: String::from("sample::Callable::call"),
        attributes: declaration_attributes,
        contracts: effect_contracts(Some(whole_contract()), Some(whole_contract())),
    });
    let artifact = ArtifactFacts::new(
        vec![body(
            root,
            "sample::root_80",
            vec![invocation],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
        Vec::new(),
    )
    .expect("targetless call with independent declaration surface");
    let config = crate::config::test_from_manifest_str(
        r#"
                [panic.coverage]
                unresolved-call-target = "warn"
                [safety.coverage]
                unresolved-call-target = "warn"
            "#,
    )
    .expect("unresolved coverage configuration");

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root_80"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("effect report");
    let findings = &reports[0].findings;

    assert!(findings.iter().all(|finding| !matches!(
        finding.kind,
        InterpretedFindingKind::UnresolvedCallTarget { .. }
    )));
    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                finding.effect.justification == "PANIC"
                    && matches!(finding.kind, InterpretedFindingKind::DocumentedObligation)
            })
            .count(),
        1,
    );
    assert_eq!(
        findings
            .iter()
            .filter(|finding| {
                finding.effect.justification == "SAFETY"
                    && matches!(finding.kind, InterpretedFindingKind::DocumentedObligation)
            })
            .count(),
        1,
    );
}

#[test]
fn ignored_namespaces_suppress_contracts_in_only_the_selected_effect() {
    for inherited in [false, true] {
        let root = stable_function(10);
        let declaration = stable_function(11);
        let implementation = stable_function(12);
        let path = "core::ops::index::Index::index";
        let surface = FunctionTargetFact {
            function: declaration,
            display_path: path.to_owned(),
            attributes: FunctionAttributesFact {
                has_rust_body: false,
                ..attributes(path)
            },
            contracts: effect_contracts(Some(whole_contract()), Some(whole_contract())),
        };
        let mut invocation = call(
            0,
            bodyless_declaration(declaration, path, surface.contracts.clone()),
        );
        let mut bodies = Vec::new();
        if inherited {
            invocation.target = target(implementation, "core::slice::Slice::index");
            invocation.declaration_target = Some(surface.clone());
            let mut implementation_body = body(
                implementation,
                "core::slice::Slice::index",
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            );
            implementation_body.contract_declaration = Some(surface);
            bodies.push(implementation_body);
        }
        bodies.push(body(
            root,
            "sample::root",
            vec![invocation],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ));
        let artifact = ArtifactFacts::new(bodies, Vec::new()).expect("contract artifact");
        for ignored in [false, true] {
            let manifest = if ignored {
                "[panic]\nignored-namespaces = [\"core::ops::index::Index::index\"]\n"
            } else {
                "[panic]\nignored-namespaces = []\n"
            };
            let config = crate::config::test_from_manifest_str(manifest).expect("config");
            let reports = trace_workspace(
                &artifact,
                root.def_path_hash.stable_crate_id(),
                &ArtifactAnalysisGraph::default(),
                &[InterpretationRoot {
                    function: root,
                    path: String::from("sample::root"),
                    kind: ReportRootKind::Concrete,
                }],
                &config,
            )
            .expect("report");
            for (effect, expected) in [
                (ReportEffect::Panic, usize::from(!ignored)),
                (ReportEffect::Safety, 1),
            ] {
                assert_eq!(
                    reports[0]
                        .findings
                        .iter()
                        .filter(|finding| finding.effect.key == effect.key())
                        .count(),
                    expected,
                    "inherited={inherited}, ignored={ignored}, effect={effect:?}: {:#?}",
                    reports[0].findings,
                );
            }
        }
    }
}

#[test]
fn trusted_bodyless_declarations_suppress_only_coverage_not_surface_contracts() {
    let unrelated = stable_function(0);
    let root = stable_function(10);
    let panic_declaration = stable_function(11);
    let safety_declaration = stable_function(12);

    let unrelated_panic_call = indirect_call(
        0,
        0,
        bodyless_declaration(
            panic_declaration,
            "other::PanicSurface::call",
            FunctionContractsFact::default(),
        ),
    );
    let unrelated_safety_call = indirect_call(
        1,
        1,
        bodyless_declaration(
            safety_declaration,
            "other::SafetySurface::call",
            FunctionContractsFact::default(),
        ),
    );

    let panic_call = indirect_call(
        0,
        0,
        bodyless_declaration(
            panic_declaration,
            "trusted::PanicSurface::call",
            effect_contracts(Some(whole_contract()), None),
        ),
    );

    let safety_call = indirect_call(
        1,
        1,
        bodyless_declaration(
            safety_declaration,
            "trusted::SafetySurface::call",
            effect_contracts(None, Some(whole_contract())),
        ),
    );

    let artifact = ArtifactFacts::new(
        vec![
            body(
                unrelated,
                "sample::unrelated",
                vec![unrelated_panic_call, unrelated_safety_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                root,
                "sample::root",
                vec![panic_call, safety_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("bodyless declaration artifact");
    let config = trusted_declaration_config();

    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[
            InterpretationRoot {
                function: unrelated,
                path: String::from("sample::unrelated"),
                kind: ReportRootKind::Concrete,
            },
            InterpretationRoot {
                function: root,
                path: String::from("sample::root"),
                kind: ReportRootKind::Concrete,
            },
        ],
        &config,
    )
    .expect("effect report");
    assert_trusted_surface_findings(&reports);
}

fn ignored_macro_call(target_function: FunctionId, macro_definition: FunctionId) -> CallFact {
    let mut helper_call = call(0, target(target_function, "sample::helper"));
    helper_call.macro_expansions = vec![MacroExpansionFact {
        macro_def: macro_definition.def_path_hash,
        display_path: String::from("core::ub_checks::assert_unsafe_precondition"),
        source_range: None,
    }];
    helper_call
}

#[test]
fn ignored_macro_invocation_is_local_to_the_caller_report_root() {
    let boundary_root = stable_function(100);
    let helper_root = stable_function(101);
    let helper_call = ignored_macro_call(helper_root, stable_function(102));
    let compiler_assert = EffectFact {
        marker_anchor_ranges: Vec::new(),
        id: EffectId::new(0),
        effect: EffectKey::new("panic"),
        effect_group: None,
        source_range: None,
        expanded_range: None,
        macro_expansions: Vec::new(),
        kind: EffectKind::new("bounds-check"),
    };
    let artifact = ArtifactFacts::new(
        vec![
            body(
                boundary_root,
                "sample::boundary_root",
                vec![helper_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                helper_root,
                "sample::helper",
                Vec::new(),
                vec![compiler_assert],
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("path-local ignored-macro fixture");
    let config = crate::config::test_config();
    let graph = graph_for_all_bodies(&artifact).expect("invocation graph");
    let namespaces = artifact.definition_namespace_index();
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).expect("annotations");
    let (panic, panic_boundaries) = probe_concrete_effect_for::<Panic>(
        &artifact,
        &graph,
        &annotations,
        &namespaces,
        config.effect("panic"),
    )
    .expect("panic effect");
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(ReportEffect::Panic.key(), &panic_boundaries)],
    );
    let tracked = super::TrackedEffect::new(&panic, &obligations, &panic_boundaries);
    let trace = crate::trace::trace_effect(
        &graph,
        &tracked,
        &ReportEffect::Panic.key(),
        &crate::trace::RootRoutes::new(
            &graph,
            &[graph.function(boundary_root).expect("root function")],
        ),
    );

    assert_eq!(trace.handled().count(), 1);
    assert_eq!(trace.escaped().count(), 0);

    let reports = trace_workspace(
        &artifact,
        boundary_root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[
            InterpretationRoot {
                function: boundary_root,
                path: String::from("sample::boundary_root"),
                kind: ReportRootKind::Concrete,
            },
            InterpretationRoot {
                function: helper_root,
                path: String::from("sample::helper"),
                kind: ReportRootKind::Concrete,
            },
        ],
        &config,
    )
    .expect("effect report");
    let compiler_assert_count = |report: &RootInterpretation| {
        report
            .findings
            .iter()
            .filter(|finding| matches!(finding.kind, InterpretedFindingKind::Operation { .. }))
            .count()
    };

    assert_eq!(compiler_assert_count(&reports[0]), 0);
    assert_eq!(compiler_assert_count(&reports[1]), 1);
}

#[test]
fn ignored_macro_invocation_hides_nested_panic_marker_ambiguity_from_the_caller_root() {
    let boundary_root = stable_function(110);
    let helper_root = stable_function(111);
    let helper_call = ignored_macro_call(helper_root, stable_function(112));
    let compiler_assert = |id| EffectFact {
        marker_anchor_ranges: Vec::new(),
        id: EffectId::new(id),
        effect: EffectKey::new("panic"),
        effect_group: None,
        source_range: None,
        expanded_range: None,
        macro_expansions: Vec::new(),
        kind: EffectKind::new("bounds-check"),
    };
    let artifact = ArtifactFacts::new(
        vec![
            body(
                boundary_root,
                "sample::boundary_root",
                vec![helper_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                helper_root,
                "sample::helper",
                Vec::new(),
                vec![compiler_assert(0), compiler_assert(1)],
                vec![
                    shared_justification_marker(
                        0,
                        "shared-panic-marker",
                        annotation_kind::<Panic>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(0)),
                    ),
                    shared_justification_marker(
                        1,
                        "shared-panic-marker",
                        annotation_kind::<Panic>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(1)),
                    ),
                ],
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("ignored-macro marker-ambiguity fixture");

    let reports = trace_workspace(
        &artifact,
        boundary_root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[
            InterpretationRoot {
                function: boundary_root,
                path: String::from("sample::boundary_root"),
                kind: ReportRootKind::Concrete,
            },
            InterpretationRoot {
                function: helper_root,
                path: String::from("sample::helper"),
                kind: ReportRootKind::Concrete,
            },
        ],
        &crate::config::test_config(),
    )
    .expect("effect report");
    let ambiguity_count = |root| {
        reports
            .iter()
            .find(|report| report.root.function == root)
            .expect("root report")
            .findings
            .iter()
            .filter(|finding| {
                matches!(finding.kind, InterpretedFindingKind::AmbiguousMarker { .. })
            })
            .count()
    };

    assert_eq!(ambiguity_count(boundary_root), 0);
    assert_eq!(ambiguity_count(helper_root), 1);
}

#[test]
fn ignored_macro_invocation_hides_nested_unresolved_panic_gap_from_the_caller_root() {
    let boundary_root = stable_function(120);
    let helper_root = stable_function(121);
    let helper_call = ignored_macro_call(helper_root, stable_function(122));
    let artifact = ArtifactFacts::new(
        vec![
            body(
                boundary_root,
                "sample::boundary_root",
                vec![helper_call],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            body(
                helper_root,
                "sample::helper",
                vec![targetless_call(0, 0, "unresolved function pointer")],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
        ],
        Vec::new(),
    )
    .expect("ignored-macro unresolved-call fixture");
    let config = crate::config::test_from_manifest_str(
        r#"
                [panic.coverage]
                unresolved-call-target = "warn"
            "#,
    )
    .expect("unresolved-call configuration");

    let reports = trace_workspace(
        &artifact,
        boundary_root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[
            InterpretationRoot {
                function: boundary_root,
                path: String::from("sample::boundary_root"),
                kind: ReportRootKind::Concrete,
            },
            InterpretationRoot {
                function: helper_root,
                path: String::from("sample::helper"),
                kind: ReportRootKind::Concrete,
            },
        ],
        &config,
    )
    .expect("effect report");

    assert_eq!(unresolved_panic_count(&reports, boundary_root), 0);
    assert_eq!(unresolved_panic_count(&reports, helper_root), 1);
}

#[test]
fn allowed_marker_ambiguity_preserves_other_effects_and_obligations() {
    use crate::config::LintLevel;

    let root = stable_function(47);
    let mut artifact = grouped_comment_claim_artifact(root, stable_function(48));
    for body in &mut artifact.functions {
        let offset = u32::try_from(body.markers.len()).unwrap();
        let panic_markers = body
            .markers
            .iter()
            .enumerate()
            .map(|(index, marker)| {
                let mut marker = marker.clone();
                marker.id = MarkerId::new(offset + u32::try_from(index).unwrap());
                marker.identity = format!("panic:{}", marker.identity);
                marker.kind.effect = EffectKey::new("panic");
                marker
            })
            .collect::<Vec<_>>();
        body.markers.extend(panic_markers);
    }
    let report = |panic_level, safety_level| {
        let mut config = crate::config::test_config();
        config.analysis.marker_probing = MarkerProbing::SourceCallsite;
        config.analysis.effect_doc_matching = crate::config::EffectDocMatching::Exact;
        config.effect_mut("panic").lints.ambiguous_marker = panic_level;
        config.effect_mut("safety").lints.ambiguous_marker = safety_level;
        trace_workspace(
            &artifact,
            root.def_path_hash.stable_crate_id(),
            &ArtifactAnalysisGraph::default(),
            &[InterpretationRoot {
                function: root,
                path: String::from("sample::root"),
                kind: ReportRootKind::Concrete,
            }],
            &config,
        )
        .unwrap()
        .remove(0)
        .findings
    };
    let baseline = report(LintLevel::Deny, LintLevel::Deny);
    assert_eq!(
        baseline
            .iter()
            .filter(|finding| matches!(
                finding.kind,
                InterpretedFindingKind::AmbiguousMarker {
                    justification_count: 1,
                    ref effects
                } if effects.len() == 2
            ))
            .count(),
        2
    );
    assert!(
        baseline
            .iter()
            .any(|finding| !finding.missing_requirements.is_empty())
    );
    for (panic_level, safety_level) in [
        (LintLevel::Warn, LintLevel::Warn),
        (LintLevel::Deny, LintLevel::Allow),
        (LintLevel::Allow, LintLevel::Warn),
        (LintLevel::Allow, LintLevel::Allow),
    ] {
        let expected = baseline
            .iter()
            .filter(|finding| {
                !matches!(finding.kind, InterpretedFindingKind::AmbiguousMarker { .. })
                    || !match finding.effect.key.as_str() {
                        "panic" => panic_level,
                        "safety" => safety_level,
                        _ => unreachable!(),
                    }
                    .is_allow()
            })
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(report(panic_level, safety_level), expected);
    }
}

#[test]
fn mixed_active_states_preserve_concrete_then_obligation_finding_order() {
    let (_, mut artifact) = contract_boundary_trace(ContractBoundaryScenario::Operation);
    let root = stable_function(9_970);
    let root_body = artifact
        .functions
        .iter_mut()
        .find(|body| body.function == root)
        .unwrap();
    root_body.effects.push(EffectFact {
        marker_anchor_ranges: Vec::new(),
        id: EffectId::new(0),
        effect: ReportEffect::Safety.key(),
        effect_group: None,
        source_range: None,
        expanded_range: None,
        macro_expansions: Vec::new(),
        kind: EffectKind::new("raw-pointer-dereference"),
    });
    let mut config = crate::config::test_config();
    config.analysis.marker_probing = MarkerProbing::SourceCallsite;
    let reports = trace_workspace(
        &artifact,
        root.def_path_hash.stable_crate_id(),
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: String::from("sample::root"),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .expect("mixed-state report");
    // The local operation and the callee's contract both reach this root.
    assert!(
        matches!(
            reports[0].findings.as_slice(),
            [
                InterpretedFinding {
                    kind: InterpretedFindingKind::Operation { .. },
                    ..
                },
                InterpretedFinding {
                    kind: InterpretedFindingKind::DocumentedObligation,
                    ..
                },
            ]
        ),
        "findings: {:#?}",
        reports[0].findings
    );
}

#[test]
fn const_invocations_propagate_concrete_effects_and_contracts() {
    for effect in [ReportEffect::Panic, ReportEffect::Safety] {
        for documented in [false, true] {
            for runtime_call in [false, true] {
                let root = stable_function(11000);
                let constant = stable_function(11001);
                let helper = stable_function(11002);
                let mut boundary = call(0, target(constant, "sample::constant"));
                boundary.kind = CallKindFact::ConstBody;
                let mut calls = vec![boundary];
                if runtime_call {
                    let mut runtime = call(1, target(helper, "sample::helper"));
                    runtime.call_site = CallSiteId::new(1);
                    calls.push(runtime);
                }
                let mut helper_body =
                    body(helper, "sample::helper", vec![], vec![], vec![], vec![]);
                if documented {
                    helper_body.markers.push(marker(
                        0,
                        AnnotationFactKind::new(effect.key(), AnnotationRole::Contract),
                        AnnotationTargetFact::Function(helper),
                    ));
                } else {
                    helper_body.effects.push(EffectFact {
                        marker_anchor_ranges: Vec::new(),
                        id: EffectId::new(0),
                        effect: effect.key(),
                        effect_group: Some(EffectGroupId::new(0)),
                        source_range: None,
                        expanded_range: None,
                        macro_expansions: vec![],
                        kind: EffectKind::new("test-operation"),
                    });
                }
                let artifact = ArtifactFacts::new(
                    vec![
                        body(root, "sample::root", calls, vec![], vec![], vec![]),
                        body(
                            constant,
                            "sample::constant",
                            vec![call(0, target(helper, "sample::helper"))],
                            vec![],
                            vec![],
                            vec![],
                        ),
                        helper_body,
                    ],
                    vec![],
                )
                .unwrap();
                let graph = graph_for_all_bodies(&artifact).unwrap();
                let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
                let config = crate::config::test_config();
                let domain = match effect {
                    ReportEffect::Panic => crate::effects::effect::<Panic>(config.effect("panic")),
                    ReportEffect::Safety => {
                        crate::effects::effect::<Safety>(config.effect("safety"))
                    }
                };
                let (concrete, boundaries) = probe_concrete_effect(
                    &artifact,
                    &graph,
                    &annotations,
                    &artifact.definition_namespace_index(),
                    domain.as_ref(),
                )
                .unwrap();
                let obligations = super::ObligationTracker::probe(
                    &graph,
                    &annotations,
                    config.analysis.effect_doc_matching,
                    [(effect.key(), &boundaries)],
                );
                let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
                let root_id = graph.function(root).unwrap();
                let trace = crate::trace::trace_effect(
                    &graph,
                    &tracked,
                    &effect.key(),
                    &crate::trace::RootRoutes::new(&graph, &[root_id]),
                );
                assert!(
                    trace.nodes().any(|node| node.function() == root_id),
                    "effect={effect:?}, documented={documented}, runtime_call={runtime_call}"
                );
            }
        }
    }
}

#[test]
fn marker_ambiguity_counts_only_groups_visible_from_each_root() {
    let outer = function_in_crate(1, 20);
    let inner = function_in_crate(1, 21);
    let marked_body = |function, path, calls| {
        body(
            function,
            path,
            calls,
            vec![unsafe_operation_with_provenance(0, 0, 503)],
            vec![shared_justification_marker(
                0,
                "shared-safety",
                annotation_kind::<Safety>(AnnotationRole::Justification),
                AnnotationTargetFact::Effect(EffectId::new(0)),
            )],
            vec![],
        )
    };
    let artifact = ArtifactFacts::new(
        vec![
            marked_body(
                outer,
                "sample::outer",
                vec![call(0, target(inner, "sample::inner"))],
            ),
            marked_body(inner, "sample::inner", vec![]),
        ],
        vec![],
    )
    .unwrap();
    let roots = [(outer, "sample::outer"), (inner, "sample::inner")].map(concrete_root);
    let reports = trace_workspace(
        &artifact,
        1,
        &ArtifactAnalysisGraph::default(),
        &roots,
        &crate::config::test_config(),
    )
    .unwrap();
    let ambiguities = |index: usize| {
        reports[index]
            .findings
            .iter()
            .filter(|finding| {
                matches!(finding.kind, InterpretedFindingKind::AmbiguousMarker { .. })
            })
            .collect::<Vec<_>>()
    };
    let outer_findings = ambiguities(0);
    assert_eq!(outer_findings.len(), 1);
    assert!(matches!(
        outer_findings[0].kind,
        InterpretedFindingKind::AmbiguousMarker {
            justification_count: 1,
            ref effects
        } if effects.len() == 2
    ));
    assert_eq!(
        outer_findings[0].sites.source.as_ref().unwrap().caller,
        outer
    );
    assert!(ambiguities(1).is_empty());
}

#[test]
fn marker_ambiguity_compares_header_count_with_distinct_groups() {
    let root = stable_function(500);
    for group_count in [1, 2] {
        for justification_count in [1, 2, 3] {
            let effects = vec![
                unsafe_operation_with_provenance(0, 0, 501),
                unsafe_operation_with_provenance(1, group_count - 1, 503),
            ];
            let markers = (0..2)
                .map(|id| {
                    let mut marker = shared_justification_marker(
                        id,
                        "shared-counted-marker",
                        annotation_kind::<Safety>(AnnotationRole::Justification),
                        AnnotationTargetFact::Effect(EffectId::new(id)),
                    );
                    marker.justification_count = justification_count;
                    marker
                })
                .collect();
            let artifact = ArtifactFacts::new(
                vec![body(
                    root,
                    "sample::root",
                    Vec::new(),
                    effects,
                    markers,
                    Vec::new(),
                )],
                Vec::new(),
            )
            .unwrap();
            let reports = trace_workspace(
                &artifact,
                root.def_path_hash.stable_crate_id(),
                &ArtifactAnalysisGraph::default(),
                &[InterpretationRoot {
                    function: root,
                    path: "sample::root".into(),
                    kind: ReportRootKind::Concrete,
                }],
                &crate::config::test_config(),
            )
            .unwrap();
            let ambiguities = reports[0]
                .findings
                .iter()
                .filter_map(|finding| match finding.kind {
                    InterpretedFindingKind::AmbiguousMarker {
                        justification_count,
                        ref effects,
                    } => Some((justification_count, effects.len())),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let expected = if justification_count == group_count as usize {
                vec![]
            } else {
                vec![(justification_count, group_count as usize)]
            };
            assert_eq!(
                ambiguities, expected,
                "groups={group_count}, headers={justification_count}"
            );
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the graph fixture and its assertions together"
)]
fn documented_invocation_in_a_trusted_caller_uses_its_own_context() {
    use crate::effects::obligation::TrackedEffect;
    use crate::trace::RootRoutes;

    for documented in [false, true] {
        let root = stable_function(31_001);
        let boundary = stable_function(31_002);
        let intermediate = stable_function(31_003);
        let origin = stable_function(31_004);
        let mut wrapper = body(
            intermediate,
            "consumer::wrapper",
            vec![call(0, target(origin, "dependency::origin"))],
            vec![],
            vec![],
            vec![],
        );
        if documented {
            wrapper.markers.push(marker(
                0,
                annotation_kind::<Panic>(AnnotationRole::Contract),
                AnnotationTargetFact::Function(intermediate),
            ));
        }
        let artifact = ArtifactFacts::new(
            vec![
                body(
                    root,
                    "app::root",
                    vec![call(0, target(boundary, "trusted::boundary"))],
                    vec![],
                    vec![],
                    vec![],
                ),
                body(
                    boundary,
                    "trusted::boundary",
                    vec![call(0, target(intermediate, "consumer::wrapper"))],
                    vec![],
                    vec![],
                    vec![],
                ),
                wrapper,
                body(
                    origin,
                    "dependency::origin",
                    vec![],
                    vec![EffectFact {
                        marker_anchor_ranges: Vec::new(),
                        id: EffectId::new(0),
                        effect: EffectKey::new("panic"),
                        effect_group: None,
                        source_range: None,
                        expanded_range: None,
                        macro_expansions: vec![],
                        kind: EffectKind::new("bounds-check"),
                    }],
                    vec![],
                    vec![],
                ),
            ],
            vec![],
        )
        .unwrap();
        let mut graph = graph_for_all_bodies(&artifact).unwrap();
        graph.set_dependencies(&std::collections::BTreeMap::from([(
            boundary.def_path_hash.stable_crate_id(),
            std::collections::BTreeSet::from([origin.def_path_hash.stable_crate_id()]),
        )]));
        let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
        let namespaces = artifact.definition_namespace_index();
        let config = trusted_declaration_config();
        let domain = effect::<Panic>(config.effect("panic"));
        let (concrete, boundaries) = probe_concrete_effect(
            &artifact,
            &graph,
            &annotations,
            &namespaces,
            domain.as_ref(),
        )
        .unwrap();
        let obligations = super::ObligationTracker::probe(
            &graph,
            &annotations,
            config.analysis.effect_doc_matching,
            [(EffectKey::new("panic"), &boundaries)],
        );
        let tracked = TrackedEffect::new(&concrete, &obligations, &boundaries);
        let root_id = graph.function(root).unwrap();
        let origin_id = graph.function(origin).unwrap();
        let trace = crate::trace::trace_effect(
            &graph,
            &tracked,
            &EffectKey::new("panic"),
            &RootRoutes::new(&graph, &[root_id]),
        );
        let expected_origin = if documented {
            graph.function(boundary).unwrap()
        } else {
            origin_id
        };
        for function in [root_id, graph.function(boundary).unwrap()] {
            if documented && function == root_id {
                assert!(!trace.nodes().any(|node| node.function() == root_id));
                continue;
            }
            assert!(trace.nodes().any(|node| {
                node.function() == function
                    && origin_function(&graph, node.origin()) == expected_origin
            }));
        }
        if documented {
            let stop = trace
                .handled()
                .find(|handled| {
                    matches!(
                        handled.termination(),
                        super::TrackedTermination::ContractBoundary
                    )
                })
                .unwrap();
            assert_eq!(origin_function(&graph, stop.origin()), origin_id);
        }
        let path = super::path_from_root_until(
            &artifact,
            &graph,
            root_id,
            origin_id,
            crate::effects::provenance::EffectProvenance::new(&graph, origin_id),
            |function, provenance| boundaries.is_opaque_on_path(&graph, function, provenance),
            &super::RouteAttribution::Definition(|function| {
                boundaries.is_trusted_function(function)
            }),
            |_| false,
            &mut super::SiteRenderer::default(),
        );
        assert!(
            path.is_some(),
            "diagnostic traversal must honor the same boundary"
        );
    }
}

#[test]
fn callable_shim_replaces_provenance_even_when_trusted() {
    use crate::effects::provenance::EffectProvenance;

    let source = function_in_crate(101, 1);
    let shim = exact_function(function_in_crate(102, 2), 3);
    let mut shim_body = body(
        shim,
        "core::ops::function::Fn::call",
        vec![],
        vec![],
        vec![],
        vec![],
    );
    shim_body.is_fn_ptr_shim = true;
    shim_body.provenance = FunctionFactProvenance::ConsumerInstantiation {
        consumer_stable_crate_id: 103,
    };
    let artifact = ArtifactFacts::new(
        vec![
            body(source, "callback::work", vec![], vec![], vec![], vec![]),
            shim_body,
        ],
        vec![],
    )
    .unwrap();
    let graph = graph_for_all_bodies(&artifact).unwrap();
    let source = graph.function(source).unwrap();
    let shim = graph.function(shim).unwrap();
    assert_eq!(EffectProvenance::new(&graph, shim).effective_crate(), 103);

    let mut provenance = EffectProvenance::new(&graph, source);
    provenance.enter(&graph, shim, true);
    assert_eq!(provenance.effective_crate(), 103);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the graph fixture and its assertions together"
)]
fn instantiated_trusted_definitions_preserve_untrusted_effect_provenance() {
    use crate::effects::obligation::TrackedEffect;
    use crate::effects::provenance::{EffectProvenance, EvidenceContext};
    use crate::trace::RootRoutes;

    for crate_wide in [false, true] {
        for consumer in [101, 102] {
            for documented in [false, true] {
                for effect_name in ["panic", "safety"] {
                    let root = function_in_crate(101, 1);
                    let entry = function_in_crate(102, 2);
                    let invoker = function_in_crate(104, 3);
                    let instantiated = FunctionId::exact(
                        function_in_crate(102, 4).def_path_hash,
                        serde_json::from_str("\"00000000000000010000000000000002\"").unwrap(),
                    );
                    let source = function_in_crate(103, 5);
                    let mut invocation = call(0, target(instantiated, "trusted::forward"));
                    invocation.callback_boundary = Some(crate::artifact::CallbackBoundary::Unknown);
                    let mut forwarded = body(
                        instantiated,
                        "trusted::forward",
                        vec![call(0, target(source, "dependency::source"))],
                        vec![],
                        vec![],
                        vec![],
                    );
                    forwarded.provenance = FunctionFactProvenance::ConsumerInstantiation {
                        consumer_stable_crate_id: consumer,
                    };
                    let mut source_body =
                        body(source, "dependency::source", vec![], vec![], vec![], vec![]);
                    if documented {
                        source_body.markers.push(marker(
                            0,
                            AnnotationFactKind::new(
                                EffectKey::new(effect_name),
                                AnnotationRole::Contract,
                            ),
                            AnnotationTargetFact::Function(source),
                        ));
                    } else {
                        source_body.effects.push(EffectFact {
                            marker_anchor_ranges: Vec::new(),
                            id: EffectId::new(0),
                            effect: EffectKey::new(effect_name),
                            effect_group: None,
                            source_range: None,
                            expanded_range: None,
                            macro_expansions: vec![],
                            kind: EffectKind::new("test-source"),
                        });
                    }
                    let mut direct = call(1, target(source, "dependency::source"));
                    direct.call_site = CallSiteId::new(1);
                    let mut artifact = ArtifactFacts::new(
                        vec![
                            body(
                                root,
                                "app::root",
                                vec![call(0, target(entry, "trusted::entry")), direct],
                                vec![],
                                vec![],
                                vec![],
                            ),
                            body(
                                entry,
                                "trusted::entry",
                                vec![call(0, target(invoker, "dependency::invoke"))],
                                vec![],
                                vec![],
                                vec![],
                            ),
                            body(
                                invoker,
                                "dependency::invoke",
                                vec![invocation],
                                vec![],
                                vec![],
                                vec![],
                            ),
                            forwarded,
                            source_body,
                        ],
                        vec![],
                    )
                    .unwrap();
                    for function in &mut artifact.functions {
                        if function.function.def_path_hash.stable_crate_id() == 102 {
                            function
                                .attributes
                                .namespace_candidates
                                .push("trusted".into());
                        }
                    }
                    artifact.canonicalize();
                    let mut graph = graph_for_all_bodies(&artifact).unwrap();
                    graph.set_dependencies(&std::collections::BTreeMap::from([(
                        102,
                        std::collections::BTreeSet::from([104]),
                    )]));
                    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
                    let config = if crate_wide {
                        trusted_declaration_config()
                    } else {
                        crate::config::test_from_manifest_str(
                            r#"
                        [panic]
                        trusted-boundary-namespaces = ["trusted::entry", "trusted::forward"]
                        [safety]
                        trusted-boundary-namespaces = ["trusted::entry", "trusted::forward"]
                    "#,
                        )
                        .unwrap()
                    };
                    // Use the same framework path for both concrete effect domains.
                    let domain: Box<dyn crate::effects::Effect> = match effect_name {
                        "panic" => effect::<Panic>(config.effect(effect_name)),
                        _ => effect::<Safety>(config.effect(effect_name)),
                    };
                    let (concrete, boundaries) = probe_concrete_effect(
                        &artifact,
                        &graph,
                        &annotations,
                        &artifact.definition_namespace_index(),
                        domain.as_ref(),
                    )
                    .unwrap();
                    let instantiated = graph.function(instantiated).unwrap();
                    assert!(boundaries.is_trusted_function(instantiated));
                    assert_eq!(
                        EffectProvenance::new(&graph, instantiated).effective_crate(),
                        102
                    );
                    let obligations = super::ObligationTracker::probe(
                        &graph,
                        &annotations,
                        config.analysis.effect_doc_matching,
                        [(EffectKey::new(effect_name), &boundaries)],
                    );
                    let tracked = TrackedEffect::new(&concrete, &obligations, &boundaries);
                    let root_id = graph.function(root).unwrap();
                    let source_id = graph.function(source).unwrap();
                    let ingress = graph.invocation_for_raw_call(root, CallId::new(0)).unwrap();
                    let routes = RootRoutes::new(&graph, &[root_id]);
                    let trace = crate::trace::trace_effect(
                        &graph,
                        &tracked,
                        &EffectKey::new(effect_name),
                        &routes,
                    );
                    let escaped_entry = trace.nodes().any(|node| {
                        node.function() == root_id
                            && node.sites.sink.is_some_and(|site| site.edge == ingress)
                    });
                    assert_eq!(
                        escaped_entry, !documented,
                        "consumer={consumer}, documented={documented}, effect={effect_name}"
                    );

                    let path = super::path_from_root_until(
                        &artifact,
                        &graph,
                        root_id,
                        instantiated,
                        EffectProvenance::new(&graph, source_id),
                        |f, p| boundaries.is_opaque_on_path(&graph, f, p),
                        &super::RouteAttribution::Definition(|f| boundaries.is_trusted_function(f)),
                        |_| false,
                        &mut super::SiteRenderer::default(),
                    );
                    assert!(path.is_some());
                    let mut provenance = EffectProvenance::new(&graph, source_id);
                    provenance.enter(
                        &graph,
                        instantiated,
                        boundaries.is_trusted_function(instantiated),
                    );
                    let effective = provenance.effective_crate();
                    assert_eq!(effective, 103);
                    provenance.enter(&graph, graph.function(entry).unwrap(), true);
                    assert_eq!(
                        provenance.effective_crate(),
                        effective,
                        "trusted bodies preserve previously acquired provenance"
                    );
                    assert!(provenance.allows(&graph, EvidenceContext::SourceComment));
                    for node in trace.nodes() {
                        if matches!(node.origin(), super::TrackedOrigin::Concrete(_)) {
                            assert_eq!(origin_function(&graph, node.origin()), source_id);
                        }
                    }
                }
            }
        }
    }
}
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the graph fixture and its assertions together"
)]
fn root_routes_keep_caller_occurrences_and_recursive_root_aliases() {
    use std::collections::BTreeSet;

    use crate::effects::obligation::TrackedEffect;
    use crate::trace::{EdgeScope, RootRoutes};
    let root = function_in_crate(401, 1);
    let roots = [root, exact_function(root, 2)];
    let entry = function_in_crate(402, 3);
    let nested = function_in_crate(402, 4);
    let shared = function_in_crate(403, 5);
    let mut second_call = call(1, target(entry, "vendor::entry"));
    second_call.call_site = CallSiteId::new(1);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                roots[0],
                "app::root",
                vec![call(0, target(entry, "vendor::entry")), second_call],
                vec![],
                vec![],
                vec![],
            ),
            body(
                roots[1],
                "app::root",
                vec![call(0, target(shared, "dependency::shared"))],
                vec![],
                vec![],
                vec![],
            ),
            body(
                entry,
                "vendor::entry",
                vec![call(0, target(nested, "vendor::nested"))],
                vec![],
                vec![],
                vec![],
            ),
            body(
                nested,
                "vendor::nested",
                vec![call(0, target(shared, "dependency::shared"))],
                vec![],
                vec![],
                vec![],
            ),
            body(
                shared,
                "dependency::shared",
                vec![call(0, target(nested, "vendor::nested"))],
                vec![EffectFact {
                    marker_anchor_ranges: Vec::new(),
                    id: EffectId::new(0),
                    effect: EffectKey::new("panic"),
                    effect_group: None,
                    source_range: None,
                    expanded_range: None,
                    macro_expansions: vec![],
                    kind: EffectKind::new("bounds-check"),
                }],
                vec![],
                vec![],
            ),
        ],
        vec![],
    )
    .unwrap();
    let graph = graph_for_all_bodies(&artifact).unwrap();
    let entry = graph.function(entry).unwrap();
    let shared = graph.function(shared).unwrap();
    let roots = roots.map(|root| graph.function(root).unwrap());
    let routes = RootRoutes::new(&graph, &roots);
    assert!(routes.admits(shared, EdgeScope::Body));
    let ingress = routes.parents(entry, EdgeScope::Body).collect::<Vec<_>>();
    assert_eq!(ingress.len(), 2);
    assert_ne!(ingress[0].0, ingress[1].0);
    assert!(ingress.iter().all(|(_, caller)| *caller == roots[0]));
    assert!(roots.iter().all(|&root| routes.is_root(root)));
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
    let config = trusted_declaration_config();
    let domain = effect::<Panic>(config.effect("panic"));
    let (concrete, boundaries) = probe_concrete_effect(
        &artifact,
        &graph,
        &annotations,
        &artifact.definition_namespace_index(),
        domain.as_ref(),
    )
    .unwrap();
    let key = EffectKey::new("panic");
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(key.clone(), &boundaries)],
    );
    let tracked = TrackedEffect::new(&concrete, &obligations, &boundaries);
    let trace = crate::trace::trace_effect(&graph, &tracked, &key, &routes);
    assert_eq!(
        trace
            .nodes()
            .filter(|node| node.function() == shared
                && node.sites == crate::trace::PropagationSites::default())
            .count(),
        1,
        "both root aliases share the initial panic position",
    );
    assert_eq!(
        trace
            .escaped()
            .map(|(_, node)| trace.node(node).unwrap().function())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(roots),
    );
}

#[test]
fn uncalled_trusted_root_discharges_its_implementation() {
    use crate::effects::obligation::TrackedEffect;
    use crate::trace::RootRoutes;
    for documented in [false, true] {
        let root = function_in_crate(501, 1);
        let mut function = body(root, "trusted::root", vec![], vec![], vec![], vec![]);
        function.effects.push(EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: vec![],
            kind: EffectKind::new("bounds-check"),
        });
        if documented {
            function.markers.push(marker(
                0,
                annotation_kind::<Panic>(AnnotationRole::Contract),
                AnnotationTargetFact::Function(root),
            ));
        }
        let artifact = ArtifactFacts::new(vec![function], vec![]).unwrap();
        let graph = graph_for_all_bodies(&artifact).unwrap();
        let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
        let config = trusted_declaration_config();
        let domain = effect::<Panic>(config.effect("panic"));
        let (concrete, boundaries) = probe_concrete_effect(
            &artifact,
            &graph,
            &annotations,
            &artifact.definition_namespace_index(),
            domain.as_ref(),
        )
        .unwrap();
        let obligations = super::ObligationTracker::probe(
            &graph,
            &annotations,
            config.analysis.effect_doc_matching,
            [(EffectKey::new("panic"), &boundaries)],
        );
        let tracked = TrackedEffect::new(&concrete, &obligations, &boundaries);
        let root = graph.function(root).unwrap();
        let trace = crate::trace::trace_effect(
            &graph,
            &tracked,
            &EffectKey::new("panic"),
            &RootRoutes::new(&graph, &[root]),
        );
        assert_eq!(trace.escaped().count(), 0);
        assert!(trace.unknown().next().is_none());
        assert!(trace.handled().next().is_some());
    }
}

fn concrete_root((function, path): (FunctionId, &str)) -> InterpretationRoot {
    InterpretationRoot {
        function,
        path: path.into(),
        kind: ReportRootKind::Concrete,
    }
}

#[test]
fn an_unavailable_deep_anchor_falls_back_to_the_next_local_call() {
    use super::{BTreeMap, ResolvedSourceOverrides};
    let root = function_in_crate(1, 0);
    let wrapper = function_in_crate(1, 1);
    let target_fn = function_in_crate(1, 2);
    let file = SourceFileId::new("app-source");
    let make_call = |callee, name, start| {
        let range = SourceRangeFact {
            file: file.clone(),
            byte_start: start,
            byte_end: start + 1,
        };
        let mut edge = call(0, target(callee, name));
        edge.marker_anchor_ranges.push(range.clone());
        edge.source_range = Some(range);
        edge
    };
    let outer = make_call(wrapper, "app::wrapper", 10);
    let mut inner = make_call(target_fn, "app::target", 20);
    mark_panic_invocation(&mut inner);
    let artifact = ArtifactFacts::new(
        vec![
            body(root, "app::root", vec![outer], vec![], vec![], vec![]),
            body(wrapper, "app::wrapper", vec![inner], vec![], vec![], vec![]),
            body(target_fn, "app::target", vec![], vec![], vec![], vec![]),
        ],
        vec![SourceFileFact {
            id: file,
            filename: "src/lib.rs".into(),
            logical_path: Some("src/lib.rs".into()),
            content_hash: "sha256:0123456789abcdef".into(),
            byte_len: 30,
        }],
    )
    .unwrap();
    let config = crate::config::test_config();
    for (limit, expected) in [(30, Some(20)), (15, Some(10)), (0, None)] {
        let reports = super::trace_selected_workspace(
            &artifact,
            1,
            &ArtifactAnalysisGraph::default(),
            &BTreeMap::new(),
            &[concrete_root((root, "app::root"))],
            &config,
            &ResolvedSourceOverrides::default(),
            &[effect::<Panic>(config.effect("panic"))],
            &[ReportEffect::Panic.key()].into_iter().collect(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            None,
            |range| range.byte_start < limit,
        )
        .unwrap();
        let findings = &reports[0].findings;
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(
            findings[0]
                .sites
                .justification
                .as_ref()
                .map(|r| r.byte_start),
            expected
        );
    }
}

#[test]
fn combined_roots_match_separate_item_effects_overrides_and_markers() {
    use std::collections::BTreeMap;
    let generic = function_in_crate(1, 0);
    let instance = exact_function(generic, 8);
    let marked = function_in_crate(1, 1);
    let safety = function_in_crate(1, 2);
    let target_fn = function_in_crate(1, 3);
    let mut bodies = Vec::new();
    for (function, path) in [
        (generic, "app::generic"),
        (instance, "app::generic"),
        (marked, "app::marked"),
        (safety, "app::safety"),
    ] {
        let markers = if function == marked {
            vec![shared_justification_marker(
                0,
                "marked",
                annotation_kind::<Panic>(AnnotationRole::Justification),
                AnnotationTargetFact::Call(CallId::new(0)),
            )]
        } else {
            vec![]
        };
        bodies.push(body(
            function,
            path,
            vec![call(0, target(target_fn, "app::target"))],
            vec![],
            markers,
            vec![],
        ));
    }
    bodies.push(body(
        target_fn,
        "app::target",
        vec![],
        vec![],
        vec![],
        vec![],
    ));
    let artifact = ArtifactFacts::new(bodies, vec![]).unwrap();
    let roots = [
        (generic, "app::generic"),
        (marked, "app::marked"),
        (safety, "app::safety"),
    ]
    .map(concrete_root);
    let mut config = crate::config::test_config();
    config.analysis.marker_probing = MarkerProbing::SourceCallsite;
    config.contracts.overrides = crate::contracts::ContractDocOverrides::new(vec![(
        "app::target".into(),
        "# Panics\nRequires valid input.".into(),
    )])
    .unwrap();
    let effects = [
        effect::<Panic>(config.effect("panic")),
        effect::<Safety>(config.effect("safety")),
    ];
    let selected = roots
        .iter()
        .zip(["panic", "panic", "safety"])
        .map(|(root, effect)| (root.path.clone(), [EffectKey::new(effect)].into()))
        .collect();
    let reports = |roots: &[InterpretationRoot]| {
        super::trace_selected_workspace(
            &artifact,
            1,
            &ArtifactAnalysisGraph::default(),
            &BTreeMap::new(),
            roots,
            &config,
            &crate::source_overrides::ResolvedSourceOverrides::default(),
            &effects,
            &std::collections::BTreeSet::new(),
            &selected,
            &BTreeMap::new(),
            None,
            |_| true,
        )
        .unwrap()
    };
    let combined = reports(&roots);
    for (report, root) in combined.iter().zip(&roots) {
        assert_eq!(
            std::slice::from_ref(report),
            reports(std::slice::from_ref(root))
        );
        assert_eq!(report.completeness.effects.len(), 1);
    }
    assert!(
        combined[0]
            .findings
            .iter()
            .any(|f| f.kind == InterpretedFindingKind::DocumentedObligation)
    );
    assert!(combined[1..].iter().all(|r| r.findings.is_empty()));
}

#[test]
fn nested_report_roots_keep_each_sink_and_expand_shared_hops_once() {
    let outer = function_in_crate(1, 0);
    let a = function_in_crate(1, 1);
    let b = function_in_crate(1, 2);
    let wrapper = function_in_crate(1, 3);
    let inner = function_in_crate(1, 4);
    let source = function_in_crate(1, 5);
    let mut second = call(1, target(wrapper, "app::wrapper"));
    second.call_site = CallSiteId::new(1);
    let mut bodies = vec![];
    for (function, path, calls) in [
        (outer, "app::outer", vec![call(0, target(a, "app::a"))]),
        (
            a,
            "app::a",
            vec![call(0, target(wrapper, "app::wrapper")), second],
        ),
        (b, "app::b", vec![call(0, target(wrapper, "app::wrapper"))]),
        (
            wrapper,
            "app::wrapper",
            vec![call(0, target(inner, "app::inner"))],
        ),
        (
            inner,
            "app::inner",
            vec![call(0, target(source, "app::source"))],
        ),
    ] {
        bodies.push(body(function, path, calls, vec![], vec![], vec![]));
    }
    bodies.push(body(
        source,
        "app::source",
        vec![],
        vec![],
        vec![marker(
            0,
            annotation_kind::<Safety>(AnnotationRole::Contract),
            AnnotationTargetFact::Function(source),
        )],
        vec![],
    ));
    let artifact = ArtifactFacts::new(bodies, vec![]).unwrap();
    let mut config = crate::config::test_config();
    config.analysis.marker_probing = MarkerProbing::SourceCallsite;
    let roots = [(outer, "app::outer"), (a, "app::a"), (b, "app::b")].map(concrete_root);
    let reports = |roots: &[InterpretationRoot]| {
        trace_workspace(
            &artifact,
            1,
            &ArtifactAnalysisGraph::default(),
            roots,
            &config,
        )
        .unwrap()
    };
    for ((report, root), expected_calls) in
        reports(&roots)
            .into_iter()
            .zip(&roots)
            .zip([vec![0], vec![0, 1], vec![0]])
    {
        assert_eq!(report, reports(std::slice::from_ref(root)).remove(0));
        let calls: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.kind == InterpretedFindingKind::DocumentedObligation)
            .map(|f| f.sites.sink.as_ref().unwrap().call.index())
            .collect();
        assert_eq!(calls, expected_calls);
    }

    let graph = graph_for_all_bodies(&artifact).unwrap();
    let annotations = AnnotationIndex::from_artifact(&artifact, &graph).unwrap();
    let domain = effect::<Safety>(config.effect("safety"));
    let (concrete, boundaries) = probe_concrete_effect(
        &artifact,
        &graph,
        &annotations,
        &artifact.definition_namespace_index(),
        domain.as_ref(),
    )
    .unwrap();
    let obligations = super::ObligationTracker::probe(
        &graph,
        &annotations,
        config.analysis.effect_doc_matching,
        [(domain.key().clone(), &boundaries)],
    );
    let tracked = super::TrackedEffect::new(&concrete, &obligations, &boundaries);
    let routes = crate::trace::RootRoutes::new(
        &graph,
        &roots.map(|root| graph.function(root.function).unwrap()),
    );
    let trace = crate::trace::trace_effect(&graph, &tracked, domain.key(), &routes);
    // One originating call, then one expansion per distinct caller edge.
    assert_eq!(trace.expanded_hops, 6);
}

#[test]
fn deep_contract_propagation_keeps_both_root_call_sites() {
    const DEPTH: u64 = 10_001;
    let source = function_in_crate(1, DEPTH);
    let root = function_in_crate(1, 0);
    let artifact = ArtifactFacts::new(
        (0..=DEPTH)
            .map(|index| {
                let function = function_in_crate(1, index);
                let path = format!("app::f{index}");
                let mut calls = Vec::new();
                let mut markers = Vec::new();
                if function == source {
                    markers.push(marker(
                        0,
                        annotation_kind::<Safety>(AnnotationRole::Contract),
                        AnnotationTargetFact::Function(source),
                    ));
                } else {
                    let next_path = format!("app::f{}", index + 1);
                    let next = function_in_crate(1, index + 1);
                    calls.push(call(0, target(next, &next_path)));
                    if function == root {
                        let mut second = call(1, target(next, &next_path));
                        second.call_site = CallSiteId::new(1);
                        calls.push(second);
                    }
                }
                body(function, &path, calls, vec![], markers, vec![])
            })
            .collect(),
        vec![],
    )
    .unwrap();
    let mut config = crate::config::test_config();
    config.analysis.marker_probing = MarkerProbing::SourceCallsite;
    let reports = trace_workspace(
        &artifact,
        1,
        &ArtifactAnalysisGraph::default(),
        &[InterpretationRoot {
            function: root,
            path: "app::f0".into(),
            kind: ReportRootKind::Concrete,
        }],
        &config,
    )
    .unwrap();
    let report = &reports[0];
    assert!(completeness_for(report, ReportEffect::Safety).complete);
    let root_calls = report
        .findings
        .iter()
        .filter(|finding| matches!(finding.kind, InterpretedFindingKind::DocumentedObligation))
        .map(|finding| {
            assert_eq!(finding.sites.source.as_ref().unwrap().target, Some(source));
            finding.sites.sink.as_ref().unwrap().call
        })
        .collect::<Vec<_>>();
    assert_eq!(root_calls, [CallId::new(0), CallId::new(1)]);
}

#[test]
fn unresolved_coverage_merges_inner_routes_with_the_same_source_and_sink() {
    let root = function_in_crate(1, 0);
    let wrapper = function_in_crate(1, 1);
    let helper = function_in_crate(1, 2);
    let mut second = call(1, target(helper, "app::helper"));
    second.call_site = CallSiteId::new(1);
    let artifact = ArtifactFacts::new(
        vec![
            body(
                root,
                "app::root",
                vec![call(0, target(wrapper, "app::wrapper"))],
                vec![],
                vec![],
                vec![],
            ),
            body(
                wrapper,
                "app::wrapper",
                vec![call(0, target(helper, "app::helper")), second],
                vec![],
                vec![],
                vec![],
            ),
            body(
                helper,
                "app::helper",
                vec![targetless_call(0, 0, "function pointer")],
                vec![],
                vec![],
                vec![],
            ),
        ],
        vec![],
    )
    .unwrap();
    let config = trusted_declaration_config();
    let selected = super::selected_effect_objects(&super::EffectSelection::default(), &config);
    let effects = selected.iter().map(|effect| effect.key().clone()).collect();
    let reports = super::trace_selected_workspace(
        &artifact,
        1,
        &ArtifactAnalysisGraph::default(),
        &std::collections::BTreeMap::new(),
        &[InterpretationRoot {
            function: root,
            path: "app::root".into(),
            kind: ReportRootKind::Concrete,
        }],
        &config,
        &super::ResolvedSourceOverrides::default(),
        &selected,
        &effects,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
        None,
        |_| true,
    )
    .unwrap();
    let findings = reports[0]
        .findings
        .iter()
        .filter(|finding| {
            finding.effect.key == ReportEffect::Safety.key()
                && matches!(
                    finding.kind,
                    InterpretedFindingKind::UnresolvedCallTarget { .. }
                )
        })
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].sites.sink.as_ref().unwrap().caller, root);
    assert_eq!(findings[0].sites.source.as_ref().unwrap().caller, helper);
}
