//! Adapts effect-trace results to diagnostics and JSON findings.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use rustc_hir::def_id::LOCAL_CRATE;
use rustc_middle::ty::TyCtxt;
use rustc_span::{BytePos, Span};
use sniff_test_core::artifact::{
    ArtifactFacts, CallKindFact, ContractRequirementFact, EffectKey, FunctionFact, FunctionId,
    SourceFileFact, SourceRangeFact, StableDefPathHash, StableInstanceHash,
};
use sniff_test_core::artifact_cache::ArtifactScope;
use sniff_test_core::compiler::source::{CachedSourceMap, stable_source_file_id};
use sniff_test_core::config::{EffectDocMatching, SniffTestConfig};
use sniff_test_core::effects::{Effect, EffectMetadata};
use sniff_test_core::namespace::canonical_namespace;
use sniff_test_core::report::{EffectReportError, ExplainRecord, trace_selected_workspace};
use sniff_test_core::report_model::{
    EffectFindingClass, IncompleteReason, InterpretationRoot, InterpretedCallee,
    InterpretedFinding, InterpretedFindingKind, InterpretedPath, InterpretedSite,
    InterpretedSiteKind, MarkerEffectSite, RootInterpretation, TraceId, UnresolvedCallCoverage,
    UnresolvedCallMechanism, UnresolvedCallSite,
};
use sniff_test_core::report_roots::ReportRoot;
use sniff_test_core::source_overrides::{ContractSourceArtifact, resolve_source_overrides};
use sniff_test_core::workspace::ArtifactAnalysisGraph;

use super::findings::{
    DiagnosticMessage, Finding, FindingDiagnostic, FindingKind, FindingOwner, OwnerScope,
    SourceEvidence, compact_function_name,
};
use super::report::render_span;

#[allow(
    clippy::too_many_arguments,
    reason = "rustc context and its metadata loader accompany the workspace interpretation inputs"
)]
/// Convert core interpretations into findings with source locations, and keep
/// per effect what `--explain` needs to list each traced finding's paths.
///
/// # Errors
///
/// Returns an error if workspace facts cannot be traced or interpreted.
pub fn interpret_workspace<'tcx>(
    tcx: TyCtxt<'tcx>,
    local: &ArtifactFacts,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
    metadata_loader: &dyn rustc_metadata::creader::MetadataLoader,
    report_roots: &[ReportRoot<'tcx>],
    config: &SniffTestConfig,
    package_version: Option<&str>,
    effects: &[Box<dyn Effect + '_>],
    cli_effects: &BTreeSet<EffectKey>,
    item_effects: &BTreeMap<String, BTreeSet<EffectKey>>,
) -> Result<WorkspaceInterpretation, EffectReportError> {
    let roots = report_roots
        .iter()
        .copied()
        .map(|root| interpretation_root(tcx, root))
        .collect::<Vec<_>>();
    let crate_dependencies = sniff_test_core::compiler::dependencies::load_crate_dependencies(
        tcx,
        local,
        dependencies,
        metadata_loader,
    )
    .map_err(EffectReportError::new)?;
    let mut crate_names = BTreeMap::from([(
        local_stable_crate_id,
        tcx.crate_name(LOCAL_CRATE).to_string(),
    )]);
    for crate_num in tcx.crates(()) {
        crate_names.insert(
            tcx.stable_crate_id(*crate_num).as_u64(),
            tcx.crate_name(*crate_num).to_string(),
        );
    }
    for artifact in dependencies.artifacts() {
        crate_names
            .entry(artifact.artifact.id.stable_crate_id)
            .or_insert_with(|| artifact.artifact.crate_name.clone());
    }
    let crate_name = tcx.crate_name(LOCAL_CRATE);
    let local_source = ContractSourceArtifact::new(
        local_stable_crate_id,
        crate_name.as_str(),
        package_version,
        local,
    );
    let source_overrides = resolve_source_overrides(
        tcx,
        &config.contracts.overrides,
        local_source,
        dependencies,
        &effects
            .iter()
            .map(|effect| effect.metadata().clone())
            .collect::<Vec<_>>(),
    )
    .map_err(|error| EffectReportError::new(error.to_string()))?;
    let sources = SourceResolver::new(tcx, local, local_stable_crate_id, dependencies);

    // Ask rustc which real files belong to this compilation. A #[path] module
    // may be outside the package directory and still be editable local source.
    let local_files: BTreeSet<_> = tcx
        .sess
        .source_map()
        .files()
        .iter()
        .filter(|file| file.cnum == LOCAL_CRATE && file.is_real_file())
        .map(|file| stable_source_file_id(file))
        .collect();
    let result = trace_selected_workspace(
        local,
        local_stable_crate_id,
        dependencies,
        &crate_dependencies,
        &roots,
        config,
        &source_overrides,
        effects,
        cli_effects,
        item_effects,
        &crate_names,
        |range| local_files.contains(&range.file) && sources.resolve(Some(range)).0.is_some(),
    )?;
    Ok(WorkspaceInterpretation {
        findings: adapt_result(&sources, result.roots, config.analysis.effect_doc_matching),
        explanations: result.explanations,
    })
}

pub struct WorkspaceInterpretation {
    pub findings: Vec<Finding>,
    pub explanations: BTreeMap<EffectKey, ExplainRecord>,
}

/// The finding with trace ID `id` in `record`, with a note per step of every
/// execution path behind it. `None` when `record` has no such finding.
#[allow(
    clippy::too_many_arguments,
    reason = "rustc context and the unit's facts accompany the explained record"
)]
#[must_use]
pub fn explain_finding(
    tcx: TyCtxt<'_>,
    local: &ArtifactFacts,
    local_stable_crate_id: u64,
    dependencies: &ArtifactAnalysisGraph,
    record: &ExplainRecord,
    id: TraceId,
    effect: &EffectMetadata,
    effect_doc_matching: EffectDocMatching,
) -> Option<Vec<Finding>> {
    let explained = record.explain(id, effect)?;
    let sources = SourceResolver::new(tcx, local, local_stable_crate_id, dependencies);
    Some(adapt_result(&sources, vec![explained], effect_doc_matching))
}

fn interpretation_root<'tcx>(tcx: TyCtxt<'tcx>, root: ReportRoot<'tcx>) -> InterpretationRoot {
    let instance = root.execution_instance(tcx);
    let definition = StableDefPathHash::from_def_id(tcx, instance.def_id());
    let function =
        if instance.def_id() != root.def_id() || matches!(root, ReportRoot::Concrete { .. }) {
            FunctionId::exact(definition, StableInstanceHash::from_instance(tcx, instance))
        } else {
            FunctionId::generic(definition)
        };
    InterpretationRoot {
        function,
        path: canonical_namespace(tcx, root.def_id()),
        kind: root.kind(),
    }
}

fn adapt_result(
    sources: &SourceResolver<'_, '_>,
    result: Vec<RootInterpretation>,
    effect_doc_matching: EffectDocMatching,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for root in result {
        findings.extend(
            root.findings
                .into_iter()
                .map(|finding| adapt_finding(sources, &root.root, &finding, effect_doc_matching)),
        );
        for (effect, completeness) in root.completeness.effects {
            for reason in completeness.reasons {
                findings.push(adapt_incomplete(
                    sources,
                    &root.root,
                    FindingKind::Effect {
                        effect: effect.as_str().to_owned(),
                        finding: EffectFindingClass::AnalysisIncomplete,
                        operation: None,
                    },
                    effect.as_str(),
                    reason,
                ));
            }
        }
    }
    findings
}

fn adapt_finding(
    sources: &SourceResolver<'_, '_>,
    root: &InterpretationRoot,
    finding: &InterpretedFinding,
    effect_doc_matching: EffectDocMatching,
) -> Finding {
    let target = displayed_target(finding);
    let missing_requirements =
        rendered_requirements(&finding.missing_requirements, effect_doc_matching);
    let requirements = rendered_requirements(&finding.requirements, effect_doc_matching);
    let owner = sources.owner(finding.function);
    let source_evidence = finding.marker_evidence.map(SourceEvidence::from);
    let (kind, reason, message) =
        finding_description(finding, root, target.as_deref(), &owner, source_evidence);
    let (recorded_span, source_error) = sources.resolve(finding.source_range.as_ref());
    let ambiguity_range = ambiguity_primary_range(finding);
    let effect_span = sources.resolve(ambiguity_range).0.or(recorded_span);
    let source_order_range = ambiguity_range
        .or_else(|| expanded_operation(finding).map(|(_, range)| range))
        .or(finding.source_range.as_ref());
    let root_span = sources.function_span(root.function);
    let diagnostic_span = if is_source_kind(&finding.kind) {
        root_span.or(effect_span)
    } else if source_error.is_some() {
        None
    } else {
        diagnostic_primary_span(root_span, effect_span)
    };
    let function = public_function_path(finding);
    let unresolved_call = match finding.kind {
        InterpretedFindingKind::UnresolvedCallTarget { site } => Some(site),
        _ => None,
    };
    let mut diagnostic = FindingDiagnostic {
        span: diagnostic_span,
        second_primary_span: None,
        message,
        messages: Vec::new(),
    };
    if let Some(error) = source_error {
        diagnostic.messages.push(DiagnosticMessage::Note(format!(
            "the recorded source location was unavailable: {error}"
        )));
    }
    let sink = finding
        .sites
        .sink
        .as_ref()
        .and_then(|site| sources.resolve(site.source_range.as_ref()).0);
    add_sink_note(&mut diagnostic, root, finding, sink, effect_span);
    let justification_marker = decorate_finding(
        sources,
        &mut diagnostic,
        root,
        finding,
        &owner,
        source_evidence,
        effect_span,
        effect_doc_matching,
    );
    add_execution_path_notes(sources, &mut diagnostic, &finding.paths);
    let effect_display = match &finding.kind {
        InterpretedFindingKind::Operation { operation } => {
            Some(operation.as_str().replace('-', " "))
        }
        _ => None,
    };

    Finding {
        justification_span: sources
            .resolve(finding.sites.justification.as_ref())
            .0
            .map(|span| render_span(sources.tcx, span)),
        sink_span: sink.map(|span| render_span(sources.tcx, span)),
        root: Some(root.path.clone()),
        root_kind: Some(root.kind),
        root_span: root_span.map(|span| render_span(sources.tcx, span)),
        function,
        target,
        span: effect_span.map(|span| render_span(sources.tcx, span)),
        owner: Some(owner),
        source_evidence,
        unresolved_call,
        missing_requirements,
        requirements,
        effect_span,
        justification_marker,
        effect_display,
        trace_id: finding.trace_id.map(|id| id.to_string()),
        ..Finding::new(kind, reason, diagnostic)
    }
    .with_source_order(
        source_order_range.and_then(|range| sources.source_file(range)),
        source_order_range,
    )
}

/// The callee path to report; an unresolved call has no target to name.
fn displayed_target(finding: &InterpretedFinding) -> Option<String> {
    match (&finding.kind, finding.callee.as_ref()) {
        (InterpretedFindingKind::UnresolvedCallTarget { .. }, Some(callee))
            if callee.function.is_none() =>
        {
            None
        }
        (_, callee) => callee.map(|callee| callee.path.clone()),
    }
}

fn rendered_requirements(
    requirements: &[ContractRequirementFact],
    effect_doc_matching: EffectDocMatching,
) -> Vec<String> {
    displayed_requirements(requirements, effect_doc_matching)
        .iter()
        .map(render_requirement)
        .collect()
}

/// The macro that contains the operation and its definition-site range.
fn expanded_operation(finding: &InterpretedFinding) -> Option<(&str, &SourceRangeFact)> {
    if !matches!(finding.kind, InterpretedFindingKind::Operation { .. }) {
        return None;
    }
    let site = finding.sites.source.as_ref()?;
    let path = site.presenting_macro()?;
    let range = site.source_range.as_ref()?;
    (Some(range) != finding.source_range.as_ref()).then_some((path, range))
}

/// One note per call on every explained execution path, root first.
fn add_execution_path_notes(
    sources: &SourceResolver<'_, '_>,
    diagnostic: &mut FindingDiagnostic,
    paths: &[InterpretedPath],
) {
    for (path_index, path) in paths.iter().enumerate() {
        for (step_index, step) in path.steps.iter().enumerate() {
            let note = format!(
                "execution path {}/{}, step {}/{}: {}",
                path_index + 1,
                paths.len(),
                step_index + 1,
                path.steps.len(),
                render_path_step(step),
            );
            diagnostic
                .messages
                .push(match sources.resolve(step.source_range.as_ref()).0 {
                    Some(span) => DiagnosticMessage::SpanNote(span, note),
                    None => DiagnosticMessage::Note(note),
                });
        }
    }
}

fn render_path_step(step: &InterpretedSite) -> String {
    let label = match step.kind {
        InterpretedSiteKind::Reachability(kind) => match kind {
            CallKindFact::ModeledCall => "modeled-call",
            CallKindFact::DirectCall => "direct-call",
            CallKindFact::TailCall => "tail-call",
            CallKindFact::Drop => "drop",
            CallKindFact::DropInPlace => "drop-in-place",
            CallKindFact::MacroExpansion => "macro-expansion",
            CallKindFact::ConstBody => "const-body",
            CallKindFact::Assert => "assert",
            CallKindFact::IndirectCall => "indirect-call",
        },
        InterpretedSiteKind::CallbackSupplier => "callback-supplier",
        InterpretedSiteKind::UnresolvedCallbackSupplier => "unresolved-callback-supplier",
        InterpretedSiteKind::EffectOperation => "effect-operation",
    };
    let display = |path: &str| {
        path.strip_prefix("macro ").map_or_else(
            || compact_function_name(path).to_owned(),
            |name| format!("macro {}", compact_function_name(name)),
        )
    };
    format!(
        "`{}` --{label}-> `{}`",
        display(&step.caller_path),
        display(step.target_path.as_deref().unwrap_or("unknown target")),
    )
}

fn add_sink_note(
    diagnostic: &mut FindingDiagnostic,
    root: &InterpretationRoot,
    finding: &InterpretedFinding,
    sink: Option<Span>,
    effect_span: Option<Span>,
) {
    if matches!(
        finding.kind,
        InterpretedFindingKind::UnresolvedCallTarget { .. }
            | InterpretedFindingKind::UndocumentedInvocation { .. }
    ) && let Some(site) = sink.filter(|span| Some(*span) != effect_span)
    {
        diagnostic.messages.push(DiagnosticMessage::SpanNote(
            site,
            format!(
                "`{}` reaches this call here",
                compact_function_name(&root.path)
            ),
        ));
    }
}

fn public_function_path(finding: &InterpretedFinding) -> Option<String> {
    match finding.kind {
        InterpretedFindingKind::AmbiguousRequirement { .. } => finding
            .callee
            .as_ref()
            .map(|callee| callee.path.clone())
            .or_else(|| Some(finding.function_path.clone())),
        _ => Some(finding.function_path.clone()),
    }
}

fn ambiguity_primary_range(finding: &InterpretedFinding) -> Option<&SourceRangeFact> {
    matches!(
        &finding.kind,
        InterpretedFindingKind::AmbiguousRequirement { .. }
    )
    .then(|| {
        finding
            .requirements
            .first()
            .and_then(|requirement| requirement.source_range.as_ref())
    })
    .flatten()
}

fn finding_description(
    finding: &InterpretedFinding,
    root: &InterpretationRoot,
    target: Option<&str>,
    owner: &FindingOwner,
    source_evidence: Option<SourceEvidence>,
) -> (FindingKind, String, String) {
    let effect = &finding.effect;
    let effect_name = effect.key.as_str();
    let obligation = effect.obligation;
    let class = |operation: Option<String>| FindingKind::Effect {
        effect: effect_name.to_owned(),
        finding: finding.kind.class(),
        operation,
    };

    match &finding.kind {
        InterpretedFindingKind::Operation { operation } => {
            let subject = operation.as_str().replace('-', " ");
            source_marker_description(
                class(Some(operation.as_str().to_owned())),
                &subject,
                effect,
                owner,
                source_evidence,
                false,
            )
        }
        InterpretedFindingKind::Invocation { operation } => {
            let subject = target.map_or_else(
                || format!("{effect_name} invocation"),
                |target| format!("{effect_name} invocation to `{target}`"),
            );
            source_marker_description(
                class(Some(operation.as_str().to_owned())),
                &subject,
                effect,
                owner,
                source_evidence,
                false,
            )
        }
        InterpretedFindingKind::UndocumentedInvocation { .. } => {
            let callee = target.unwrap_or("effect boundary");
            let subject = format!(
                "call to `{callee}` may produce the {effect_name} effect, but `{callee}` has no documented `# {obligation}` obligation"
            );
            (class(None), subject.clone(), subject)
        }
        InterpretedFindingKind::DocumentedObligation => {
            let subject = format!(
                "call to `{}` with a documented `# {}` obligation",
                target.unwrap_or("effect boundary"),
                obligation
            );
            source_marker_description(
                class(None),
                &subject,
                effect,
                owner,
                source_evidence,
                !finding.missing_requirements.is_empty(),
            )
        }
        InterpretedFindingKind::UnresolvedCallTarget { site } => {
            let boundary = unresolved_target_summary(*site, target).replace('`', "");
            let subject = format!("{effect_name} effect coverage is incomplete for {boundary}");
            (
                class(None),
                subject.clone(),
                format!(
                    "function `{}` has incomplete {} coverage",
                    root.path, effect_name
                ),
            )
        }
        InterpretedFindingKind::AmbiguousRequirement { normalized_name } => {
            let subject = format!(
                "`{}` has multiple # {obligation} requirements named `{normalized_name}`",
                target.unwrap_or(&finding.function_path)
            );
            (
                class(None),
                subject.clone(),
                format!(
                    "`{}` has an ambiguous `# {}` requirement name",
                    target.unwrap_or(&finding.function_path),
                    obligation
                ),
            )
        }
        InterpretedFindingKind::AmbiguousMarker {
            justification_count,
            effects,
        } => {
            let subject = marker_count_description(effect, *justification_count, effects.len());
            (
                class(None),
                subject.clone(),
                format!(
                    "function `{}` has an ambiguous `// {}:` marker",
                    finding.function_path, effect.justification
                ),
            )
        }
    }
}

fn marker_count_description(
    effect: &EffectMetadata,
    justification_count: usize,
    effect_count: usize,
) -> String {
    let justification_suffix = if justification_count == 1 { "" } else { "s" };
    let group_suffix = if effect_count == 1 { "" } else { "s" };
    format!(
        "marker has {justification_count} `// {}:` justification{justification_suffix} for {effect_count} {} effect group{group_suffix}",
        effect.justification,
        effect.key.as_str()
    )
}

fn source_marker_description(
    kind: FindingKind,
    subject: &str,
    effect: &EffectMetadata,
    owner: &FindingOwner,
    evidence: Option<SourceEvidence>,
    has_remaining_requirements: bool,
) -> (FindingKind, String, String) {
    let reason = evidence.map_or_else(
        || subject.to_owned(),
        |evidence| {
            source_evidence_reason(subject, effect, owner, evidence, has_remaining_requirements)
        },
    );
    (kind, reason.clone(), reason)
}

fn source_evidence_reason(
    subject: &str,
    effect: &EffectMetadata,
    owner: &FindingOwner,
    evidence: SourceEvidence,
    has_remaining_requirements: bool,
) -> String {
    let marker = effect.justification;
    match evidence {
        SourceEvidence::VerifiedAbsent => match owner.scope {
            OwnerScope::Workspace => {
                format!("{subject} has no recorded `// {marker}:` justification")
            }
            OwnerScope::Dependency => format!(
                "dependency crate {} has no recorded `// {marker}:` justification for {subject}",
                owner_crate_label(owner)
            ),
            OwnerScope::Toolchain => format!(
                "toolchain crate {} has no recorded `// {marker}:` justification for {subject}",
                owner_crate_label(owner)
            ),
            OwnerScope::Unknown => format!(
                "source owner {} has no recorded `// {marker}:` justification for {subject}",
                owner_crate_label(owner)
            ),
        },
        SourceEvidence::Unverified { reason } => format!(
            "could not verify `// {marker}:` justification for {subject} in {}: {}",
            owner_location(owner),
            unverified_reason(reason)
        ),
        SourceEvidence::Present if has_remaining_requirements => format!(
            "recorded `// {marker}:` justification for {subject} does not satisfy the remaining `# {}` requirements",
            effect.obligation
        ),
        SourceEvidence::Present => {
            format!("recorded `// {marker}:` justification for {subject} is unusable")
        }
    }
}

fn source_evidence_help(
    effect: &EffectMetadata,
    owner: &FindingOwner,
    evidence: SourceEvidence,
    has_remaining_requirements: bool,
) -> String {
    let marker = effect.justification;
    match (owner.scope, evidence) {
        (OwnerScope::Workspace, SourceEvidence::VerifiedAbsent) => format!(
            "add a local `// {marker}:` justification after verifying {} obligations",
            effect.key.as_str()
        ),
        (OwnerScope::Workspace, SourceEvidence::Unverified { .. }) => format!(
            "restore usable source justification, then rerun analysis before deciding how to contain this {}",
            effect.key.as_str()
        ),
        (OwnerScope::Workspace, SourceEvidence::Present) if has_remaining_requirements => format!(
            "update the recorded `// {marker}:` justification to address each remaining `# {}` requirement",
            effect.obligation
        ),
        (OwnerScope::Workspace, SourceEvidence::Present) => format!(
            "replace the unusable recorded `// {marker}:` justification with a concrete invariant"
        ),
        (OwnerScope::Dependency, SourceEvidence::VerifiedAbsent) => format!(
            "audit dependency crate {}; it has no recorded `// {marker}:` justification for this source",
            owner_crate_label(owner)
        ),
        (OwnerScope::Dependency, SourceEvidence::Unverified { .. }) => format!(
            "audit dependency crate {}; its `// {marker}:` justification could not be verified",
            owner_crate_label(owner)
        ),
        (OwnerScope::Dependency, SourceEvidence::Present) => format!(
            "audit dependency crate {}; its recorded `// {marker}:` justification does not discharge this finding",
            owner_crate_label(owner)
        ),
        (OwnerScope::Toolchain, SourceEvidence::VerifiedAbsent) => format!(
            "treat this as toolchain audit and coverage information for crate {}; no local source edit can add its `// {marker}:` justification",
            owner_crate_label(owner)
        ),
        (OwnerScope::Toolchain, SourceEvidence::Unverified { .. }) => format!(
            "treat this as toolchain audit and coverage information for crate {}; its `// {marker}:` justification could not be verified",
            owner_crate_label(owner)
        ),
        (OwnerScope::Toolchain, SourceEvidence::Present) => format!(
            "review toolchain audit and coverage for crate {}; its recorded `// {marker}:` justification does not discharge this finding",
            owner_crate_label(owner)
        ),
        (OwnerScope::Unknown, SourceEvidence::VerifiedAbsent) => format!(
            "inspect the source owner before deciding where to record `// {marker}:` justification"
        ),
        (OwnerScope::Unknown, SourceEvidence::Unverified { .. }) => format!(
            "inspect the source owner and restore verifiable `// {marker}:` justification before choosing a remediation"
        ),
        (OwnerScope::Unknown, SourceEvidence::Present) => format!(
            "inspect the source owner's recorded `// {marker}:` justification; it does not discharge this finding"
        ),
    }
}

fn external_justification_help(
    effect: &EffectMetadata,
    evidence: SourceEvidence,
    has_partial_path_evidence: bool,
) -> String {
    if has_partial_path_evidence {
        format!(
            "this trace already discharges some `# {}` requirements; at this local call, record only the remaining requirements after verifying them",
            effect.obligation
        )
    } else {
        match evidence {
            SourceEvidence::VerifiedAbsent => {
                format!(
                    "justify this local call with `// {}:`",
                    effect.justification
                )
            }
            SourceEvidence::Unverified { .. } => format!(
                "inspect or guard this local call while the external {} justification remains unverified",
                effect.justification
            ),
            SourceEvidence::Present => format!(
                "address the remaining external {} obligation at this local call",
                effect.justification
            ),
        }
    }
}

fn owner_crate_label(owner: &FindingOwner) -> String {
    owner
        .crate_name
        .as_deref()
        .map_or_else(|| String::from("<unknown>"), |name| format!("`{name}`"))
}

fn owner_location(owner: &FindingOwner) -> String {
    match owner.scope {
        OwnerScope::Workspace => format!("workspace crate {}", owner_crate_label(owner)),
        OwnerScope::Dependency => format!("dependency crate {}", owner_crate_label(owner)),
        OwnerScope::Toolchain => format!("toolchain crate {}", owner_crate_label(owner)),
        OwnerScope::Unknown => format!("source owner {}", owner_crate_label(owner)),
    }
}

const fn unverified_reason(
    reason: sniff_test_core::artifact::UnverifiedMarkerProbeReason,
) -> &'static str {
    match reason {
        sniff_test_core::artifact::UnverifiedMarkerProbeReason::NoUsableSourceSpan => {
            "no usable span was available for marker association"
        }
        sniff_test_core::artifact::UnverifiedMarkerProbeReason::SourceUnavailable => {
            "the recorded source was unavailable"
        }
    }
}

fn diagnostic_primary_span(root_span: Option<Span>, effect_span: Option<Span>) -> Option<Span> {
    effect_span.or(root_span)
}

const fn is_source_kind(kind: &InterpretedFindingKind) -> bool {
    matches!(
        kind,
        InterpretedFindingKind::Operation { .. }
            | InterpretedFindingKind::Invocation { .. }
            | InterpretedFindingKind::DocumentedObligation
    )
}

struct EffectDiagnosticWriter<'a, 'tcx, 'analysis> {
    sources: &'a SourceResolver<'tcx, 'analysis>,
    diagnostic: &'a mut FindingDiagnostic,
    root: &'a InterpretationRoot,
    finding: &'a InterpretedFinding,
    owner: &'a FindingOwner,
    source_evidence: Option<SourceEvidence>,
    effect_span: Option<Span>,
    effect_doc_matching: EffectDocMatching,
    justification_marker: Option<String>,
}

impl EffectDiagnosticWriter<'_, '_, '_> {
    #[allow(
        clippy::too_many_lines,
        reason = "source classification renders operation and invocation evidence together"
    )]
    fn source(&mut self, effect: &EffectMetadata, contract: bool) {
        self.justification_marker = Some(effect.justification.to_owned());
        if let Some(span) = self.sources.function_span(self.root.function) {
            let label = if self
                .sources
                .function_body(self.root.function)
                .is_some_and(|body| body.attributes.is_exported)
            {
                "this is a public item"
            } else {
                "this is a report root"
            };
            self.diagnostic
                .messages
                .push(DiagnosticMessage::SpanLabel(span, String::from(label)));
        }
        self.add_source_locations(effect);
        if contract && let Some(target) = &self.finding.callee {
            add_contract_note(
                self.sources,
                self.diagnostic,
                target,
                self.finding.contract_source_range.as_ref(),
                &self.finding.requirements,
                effect.obligation,
            );
        }
        if self
            .finding
            .sites
            .source
            .as_ref()
            .is_some_and(|site| site.kind == InterpretedSiteKind::UnresolvedCallbackSupplier)
        {
            self.document_root(effect);
            return;
        }
        if let Some(SourceEvidence::Unverified { reason }) = self.source_evidence {
            self.diagnostic
                .messages
                .push(DiagnosticMessage::Note(format!(
                    "could not verify `// {}:` justification in {}: {}",
                    effect.justification,
                    owner_location(self.owner),
                    unverified_reason(reason),
                )));
            add_missing_requirement_notes(
                self.diagnostic,
                displayed_requirements(
                    &self.finding.missing_requirements,
                    self.effect_doc_matching,
                ),
                effect.key.as_str(),
                self.source_evidence,
            );
            self.available_source_help(effect);
            return;
        }
        if self.source_evidence == Some(SourceEvidence::VerifiedAbsent)
            && matches!(
                self.owner.scope,
                OwnerScope::Workspace | OwnerScope::Dependency
            )
        {
            self.standard_source_help(effect);
            add_missing_requirement_notes(
                self.diagnostic,
                displayed_requirements(
                    &self.finding.missing_requirements,
                    self.effect_doc_matching,
                ),
                effect.key.as_str(),
                self.source_evidence,
            );
            return;
        }
        self.source_help(effect);
        add_missing_requirement_notes(
            self.diagnostic,
            displayed_requirements(&self.finding.missing_requirements, self.effect_doc_matching),
            effect.key.as_str(),
            self.source_evidence,
        );
        if let Some(span) = self.local_placement_span() {
            add_external_justification_guidance(
                span,
                self.diagnostic,
                self.finding,
                self.owner,
                self.source_evidence,
                effect,
            );
        }
        self.document_root(effect);
    }

    fn add_source_locations(&mut self, effect: &EffectMetadata) {
        let label_span = self
            .finding
            .sites
            .sink
            .as_ref()
            .and_then(|site| self.sources.resolve(site.source_range.as_ref()).0)
            .or(self.effect_span);
        if let Some(span) = label_span {
            let shared = self
                .effect_span
                .is_some_and(|origin| origin.source_equal(span));
            let mut label = format!("this may have {} effect", effect.key.as_str());
            if shared
                && self.finding.sites.source.as_ref().is_some_and(|site| {
                    matches!(
                        site.kind,
                        InterpretedSiteKind::CallbackSupplier
                            | InterpretedSiteKind::UnresolvedCallbackSupplier
                    )
                })
            {
                label = format!("{label} ({})", self.source_endpoint_description(effect));
            }
            self.diagnostic
                .messages
                .push(DiagnosticMessage::SpanLabel(span, label));
            if let Some((path, range)) = expanded_operation(self.finding)
                && let (Some(expanded), _) = self.sources.resolve(Some(range))
                && !expanded.source_equal(span)
            {
                let name = format!("{}!", compact_function_name(path));
                add_effect_note(
                    self.diagnostic,
                    Some(expanded),
                    operation_endpoint(&name, effect),
                );
                return;
            }
            if shared {
                return;
            }
        }
        let note = self.source_endpoint_description(effect);
        add_effect_note(self.diagnostic, self.effect_span, note);
    }

    fn source_endpoint_description(&self, effect: &EffectMetadata) -> String {
        let function = compact_function_name(&self.finding.function_path);
        if matches!(self.finding.kind, InterpretedFindingKind::Operation { .. }) {
            operation_endpoint(function, effect)
        } else {
            let root = compact_function_name(&self.root.path);
            let callee = self
                .finding
                .callee
                .as_ref()
                .map_or("an unknown target", |callee| {
                    compact_function_name(&callee.path)
                });
            let source_kind = self.finding.sites.source.as_ref().map(|site| site.kind);
            if source_kind == Some(InterpretedSiteKind::CallbackSupplier) {
                format!("`{function}` supplies `{callee}` as a callback here")
            } else if source_kind == Some(InterpretedSiteKind::UnresolvedCallbackSupplier) {
                format!(
                    "this invokes `{callee}` through a callback whose supplier could not be identified"
                )
            } else if self.owner.scope == OwnerScope::Dependency {
                if let Some(crate_name) = self.owner.crate_name.as_deref() {
                    format!("`{root}` reaches `{callee}` here in dependency `{crate_name}`")
                } else {
                    format!("`{root}` reaches `{callee}` here")
                }
            } else {
                format!("`{root}` reaches `{callee}` here")
            }
        }
    }

    fn standard_source_help(&mut self, effect: &EffectMetadata) {
        self.available_source_help(effect);
        if self.owner.scope == OwnerScope::Dependency {
            self.diagnostic.messages.push(DiagnosticMessage::Help(String::from(
                "if the dependency satisfies this obligation internally, audit its source and record the justification there",
            )));
        }
    }

    /// Core drops the site when an external source with verified marker
    /// evidence already identifies where to audit.
    fn local_placement_span(&self) -> Option<Span> {
        self.sources
            .resolve(self.finding.sites.justification.as_ref())
            .0
    }

    fn available_source_help(&mut self, effect: &EffectMetadata) {
        if let Some(span) = self.local_placement_span() {
            let subject = if matches!(self.finding.kind, InterpretedFindingKind::Operation { .. })
                && Some(span) == self.effect_span
            {
                "operation"
            } else {
                "call"
            };
            let help = format!(
                "if this {subject} cannot have {} effect, explain why with a `// {}:` comment",
                effect.key.as_str(),
                effect.justification
            );
            add_placement_help(self.diagnostic, span, help);
        }
        if self.sources.function_span(self.root.function).is_some() {
            self.diagnostic
                .messages
                .push(DiagnosticMessage::Help(format!(
                    "if `{}` can have {} effect, add a `# {}` section",
                    compact_function_name(&self.root.path),
                    effect.key.as_str(),
                    effect.obligation
                )));
        }
    }

    fn source_help(&mut self, effect: &EffectMetadata) {
        add_source_evidence_help(
            self.diagnostic,
            self.finding,
            self.owner,
            self.source_evidence,
            effect,
            self.effect_span,
        );
    }

    fn unresolved(&mut self, effect: &EffectMetadata, site: UnresolvedCallSite) {
        let target = self
            .finding
            .callee
            .as_ref()
            .filter(|target| target.function.is_some())
            .map(|target| target.path.as_str());
        add_effect_note(
            self.diagnostic,
            self.effect_span,
            format!(
                "{} coverage is incomplete here: {}",
                effect.key.as_str(),
                unresolved_target_summary(site, target)
            ),
        );
        self.diagnostic
            .messages
            .push(DiagnosticMessage::Note(unresolved_coverage_note(
                site, target,
            )));
        self.diagnostic
            .messages
            .push(DiagnosticMessage::Help(unresolved_action(
                effect,
                site.mechanism,
            )));
    }

    fn ambiguous_requirement(&mut self, effect: &EffectMetadata, normalized_name: &str) {
        if self.effect_doc_matching == EffectDocMatching::Exact {
            add_ambiguous_requirement_notes(
                self.sources,
                self.diagnostic,
                self.finding,
                effect.obligation,
                normalized_name,
            );
        }
        self.diagnostic
            .messages
            .push(DiagnosticMessage::Help(String::from(
                "give each requirement a unique name",
            )));
    }

    fn ambiguous_marker(
        &mut self,
        effect: &EffectMetadata,
        justification_count: usize,
        effects: &[MarkerEffectSite],
    ) {
        self.diagnostic
            .messages
            .push(DiagnosticMessage::Note(marker_count_description(
                effect,
                justification_count,
                effects.len(),
            )));
        let mut kinds_by_range = HashMap::new();
        for site in effects {
            if let Some(range) = &site.source_range {
                kinds_by_range
                    .entry(range)
                    .or_insert_with(BTreeSet::new)
                    .insert((&site.effect, site.operation.as_ref()));
            }
        }
        for (index, site) in effects.iter().enumerate() {
            let span = self.sources.resolve(site.source_range.as_ref()).0;
            let number = index + 1;
            let shared_with_another_kind = site
                .source_range
                .as_ref()
                .and_then(|range| kinds_by_range.get(range))
                .is_some_and(|kinds| kinds.len() > 1);
            let mut note = if let Some(operation) = &site.operation
                && shared_with_another_kind
            {
                format!(
                    "effect {number} ({}::{}) comes from",
                    site.effect.as_str(),
                    operation.as_str()
                )
            } else {
                format!("effect {number} comes from")
            };
            if span.is_none() {
                note.push_str(" `");
                note.push_str(&site.description);
                note.push('`');
            }
            add_effect_note(self.diagnostic, span, note);
            if let Some(target) = &site.callee_contract {
                add_contract_note(
                    self.sources,
                    self.diagnostic,
                    target,
                    site.contract_source_range.as_ref(),
                    &[],
                    effect.obligation,
                );
            }
        }
        self.diagnostic
            .messages
            .push(DiagnosticMessage::Help(String::from(
                "match the number of nonempty justification headers to the effect-group count, or narrow the marker coverage",
            )));
    }

    fn document_root(&mut self, effect: &EffectMetadata) {
        if let Some(span) = self.sources.function_span(self.root.function) {
            let help = format!(
                "document this function's obligations with `/// # {}` here",
                effect.obligation
            );
            self.diagnostic
                .messages
                .push(DiagnosticMessage::SpanAlternativeHelp(span, help));
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the diagnostic variants and their source context stay together so their rustc UX remains directly comparable"
)]
fn decorate_finding(
    sources: &SourceResolver<'_, '_>,
    diagnostic: &mut FindingDiagnostic,
    root: &InterpretationRoot,
    finding: &InterpretedFinding,
    owner: &FindingOwner,
    source_evidence: Option<SourceEvidence>,
    effect_span: Option<Span>,
    effect_doc_matching: EffectDocMatching,
) -> Option<String> {
    let mut writer = EffectDiagnosticWriter {
        sources,
        diagnostic,
        root,
        finding,
        owner,
        source_evidence,
        effect_span,
        effect_doc_matching,
        justification_marker: None,
    };
    let effect = &finding.effect;
    match &finding.kind {
        InterpretedFindingKind::Operation { .. } | InterpretedFindingKind::Invocation { .. } => {
            writer.source(effect, false);
        }
        InterpretedFindingKind::UndocumentedInvocation { .. } => {
            writer
                .diagnostic
                .messages
                .push(DiagnosticMessage::Help(format!(
                    "document the callee's caller obligations under a `# {}` section",
                    effect.obligation
                )));
        }
        InterpretedFindingKind::DocumentedObligation => writer.source(effect, true),
        InterpretedFindingKind::UnresolvedCallTarget { site } => writer.unresolved(effect, *site),
        InterpretedFindingKind::AmbiguousRequirement { normalized_name } => {
            writer.ambiguous_requirement(effect, normalized_name);
        }
        InterpretedFindingKind::AmbiguousMarker {
            justification_count,
            effects,
        } => {
            writer.ambiguous_marker(effect, *justification_count, effects);
        }
    }
    writer.justification_marker
}

fn operation_endpoint(name: &str, effect: &EffectMetadata) -> String {
    format!(
        "`{name}` reaches {} effect operation here",
        effect.key.as_str()
    )
}

fn add_effect_note(diagnostic: &mut FindingDiagnostic, effect_span: Option<Span>, message: String) {
    if let Some(span) = effect_span {
        diagnostic
            .messages
            .push(DiagnosticMessage::SpanNote(span, message));
    } else {
        diagnostic.messages.push(DiagnosticMessage::Note(message));
    }
}

fn add_source_evidence_help(
    diagnostic: &mut FindingDiagnostic,
    finding: &InterpretedFinding,
    owner: &FindingOwner,
    evidence: Option<SourceEvidence>,
    effect: &EffectMetadata,
    effect_span: Option<Span>,
) {
    let Some(evidence) = evidence else {
        return;
    };
    if is_unjustified_dependency_effect(owner, evidence) {
        let help = format!(
            "audit dependency crate {} to justify this effect",
            owner_crate_label(owner),
        );
        diagnostic.messages.push(match effect_span {
            Some(span) => DiagnosticMessage::SpanAlternativeHelp(span, help),
            None => DiagnosticMessage::AlternativeHelp(help),
        });
    } else {
        let source_help = source_evidence_help(
            effect,
            owner,
            evidence,
            !finding.missing_requirements.is_empty(),
        );
        diagnostic
            .messages
            .push(match (owner.scope, evidence, effect_span) {
                (OwnerScope::Workspace, SourceEvidence::VerifiedAbsent, Some(span)) => {
                    DiagnosticMessage::SpanAlternativeHelp(span, source_help)
                }
                _ => DiagnosticMessage::AlternativeHelp(source_help),
            });
    }
}

fn add_external_justification_guidance(
    span: Span,
    diagnostic: &mut FindingDiagnostic,
    finding: &InterpretedFinding,
    owner: &FindingOwner,
    evidence: Option<SourceEvidence>,
    effect: &EffectMetadata,
) {
    let Some(evidence) = evidence else {
        return;
    };
    if owner.scope == OwnerScope::Workspace {
        return;
    }
    let has_partial_path_evidence = !finding.requirements.is_empty()
        && finding.missing_requirements.len() < finding.requirements.len();
    let help = external_justification_help(effect, evidence, has_partial_path_evidence);
    add_placement_help(diagnostic, span, help);
}

/// Keep an existing underline when the placement coincides with a displayed endpoint.
fn add_placement_help(diagnostic: &mut FindingDiagnostic, span: Span, help: String) {
    let shown = diagnostic.messages.iter().any(|message| match message {
        DiagnosticMessage::SpanLabel(prior, _) | DiagnosticMessage::SpanNote(prior, _) => {
            prior.source_equal(span)
        }
        _ => false,
    });
    diagnostic.messages.push(if shown {
        DiagnosticMessage::Help(help)
    } else {
        DiagnosticMessage::SpanHelp(span, help)
    });
}

fn is_unjustified_dependency_effect(owner: &FindingOwner, evidence: SourceEvidence) -> bool {
    owner.scope == OwnerScope::Dependency && evidence == SourceEvidence::VerifiedAbsent
}

fn add_contract_note(
    sources: &SourceResolver<'_, '_>,
    diagnostic: &mut FindingDiagnostic,
    target: &InterpretedCallee,
    contract_range: Option<&SourceRangeFact>,
    requirements: &[ContractRequirementFact],
    heading: &str,
) {
    let note = format!(
        "`{}` has documented `# {heading}` obligation",
        compact_function_name(&target.path)
    );
    let invoked_span = target
        .function
        .and_then(|function| sources.function_span(function));
    let declaration_span = sources.resolve(contract_range).0.or(invoked_span);
    let declaration_file = contract_range
        .and_then(|range| sources.source_file(range))
        .map(|file| Path::new(&file.filename));
    match declaration_span
        .and_then(|span| obligation_doc_source(sources, span, declaration_file, heading))
    {
        Some(ObligationDocSource::Inline(span)) => {
            diagnostic
                .messages
                .push(DiagnosticMessage::SpanNote(span, note));
            if let Some(invoked) = invoked_span.filter(|invoked| Some(*invoked) != declaration_span)
            {
                diagnostic.messages.push(DiagnosticMessage::SpanNote(
                    invoked,
                    format!(
                        "the called implementation of `{}` is here",
                        compact_function_name(&target.path)
                    ),
                ));
            }
        }
        Some(ObligationDocSource::External {
            heading: span,
            declaration,
        }) => {
            diagnostic
                .messages
                .push(DiagnosticMessage::SpanNote(span, note));
            let name = compact_function_name(&target.path);
            if let Some(prototype) = declaration.or(declaration_span) {
                diagnostic.messages.push(DiagnosticMessage::SpanNote(
                    prototype,
                    format!("`{name}` is declared here"),
                ));
            }
            if let Some(implementation) =
                invoked_span.filter(|invoked| Some(*invoked) != declaration_span)
            {
                diagnostic.messages.push(DiagnosticMessage::SpanNote(
                    implementation,
                    format!("the called implementation of `{name}` is here"),
                ));
            }
        }
        None => {
            if let Some(span) = invoked_span.or(declaration_span).or_else(|| {
                requirements
                    .first()
                    .and_then(|requirement| sources.resolve(requirement.source_range.as_ref()).0)
            }) {
                diagnostic
                    .messages
                    .push(DiagnosticMessage::SpanNote(span, note));
            } else {
                diagnostic.messages.push(DiagnosticMessage::Note(note));
            }
        }
    }
}

enum ObligationDocSource {
    Inline(Span),
    External {
        heading: Span,
        declaration: Option<Span>,
    },
}

fn obligation_doc_source(
    sources: &SourceResolver<'_, '_>,
    function_span: Span,
    declaration_file: Option<&Path>,
    heading: &str,
) -> Option<ObligationDocSource> {
    let source_map = sources.tcx.sess.source_map();
    let file = source_map.lookup_source_file(function_span.lo());
    let prefix = source_map
        .span_to_snippet(Span::with_root_ctxt(file.start_pos, function_span.lo()))
        .ok()?;
    let line_start = prefix.rfind('\n').map_or(0, |index| index + 1);
    let before = &prefix[..line_start];
    let mut start = before.len();
    for line in before.split_inclusive('\n').rev() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("///") || trimmed.starts_with("#[") || trimmed.trim().is_empty() {
            start -= line.len();
        } else {
            break;
        }
    }
    let docs_start = start;
    let docs = before.get(docs_start..)?;
    for (offset, line) in lines_with_offsets(docs) {
        let trimmed = line.trim_start();
        if let Some(comment) = trimmed.strip_prefix("///")
            && let Some(heading_offset) = markdown_heading_offset(comment, heading)
        {
            let prefix_len = line.len() - trimmed.len() + 3;
            let heading_start = docs_start + offset + prefix_len + heading_offset;
            return Some(ObligationDocSource::Inline(Span::with_root_ctxt(
                file.start_pos + BytePos(u32::try_from(heading_start).ok()?),
                function_span.hi(),
            )));
        }
    }
    let declaration_file = declaration_file?;
    for (attribute_offset, attribute_line) in lines_with_offsets(docs) {
        if let Some(relative) = literal_include_str_path(attribute_line) {
            let path = declaration_file
                .parent()?
                .join(relative)
                .canonicalize()
                .ok()?;
            let included = source_map.load_file(&path).ok()?;
            let source = source_map
                .span_to_snippet(Span::with_root_ctxt(
                    included.start_pos,
                    included.end_position(),
                ))
                .ok()?;
            for (offset, line) in lines_with_offsets(&source) {
                if let Some(heading_offset) = markdown_heading_offset(line, heading) {
                    let start = offset + heading_offset;
                    let end = offset + line.trim_end_matches(['\r', '\n']).len();
                    let heading = Span::with_root_ctxt(
                        included.start_pos + BytePos(u32::try_from(start).ok()?),
                        included.start_pos + BytePos(u32::try_from(end).ok()?),
                    );
                    let attribute_start = docs_start + attribute_offset + attribute_line.len()
                        - attribute_line.trim_start().len();
                    let declaration = u32::try_from(attribute_start).ok().map(|offset| {
                        Span::with_root_ctxt(file.start_pos + BytePos(offset), function_span.hi())
                    });
                    return Some(ObligationDocSource::External {
                        heading,
                        declaration,
                    });
                }
            }
        }
    }
    None
}

fn lines_with_offsets(source: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut offset = 0;
    source.split_inclusive('\n').map(move |line| {
        let current = offset;
        offset += line.len();
        (current, line)
    })
}

fn markdown_heading_offset(line: &str, heading: &str) -> Option<usize> {
    let indentation = line.len() - line.trim_start().len();
    let trimmed = line.trim_start();
    let markers = trimmed.bytes().take_while(|byte| *byte == b'#').count();
    if !(1..=6).contains(&markers) {
        return None;
    }
    if !trimmed.get(markers..)?.starts_with(char::is_whitespace) {
        return None;
    }
    let title = trimmed.get(markers..)?.trim();
    (title.eq_ignore_ascii_case(heading)).then_some(indentation)
}

fn literal_include_str_path(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if !trimmed.starts_with("#[doc") {
        return None;
    }
    let argument = trimmed.split_once("include_str!(")?.1.trim_start();
    let quoted = argument.strip_prefix('"')?;
    let end = quoted.find('"')?;
    quoted.get(..end)
}

fn displayed_requirements(
    requirements: &[ContractRequirementFact],
    effect_doc_matching: EffectDocMatching,
) -> &[ContractRequirementFact] {
    if effect_doc_matching == EffectDocMatching::Exact {
        requirements
    } else {
        &[]
    }
}

fn add_missing_requirement_notes(
    diagnostic: &mut FindingDiagnostic,
    requirements: &[ContractRequirementFact],
    domain: &str,
    evidence: Option<SourceEvidence>,
) {
    for requirement in requirements {
        let requirement = render_requirement(requirement);
        let note = match evidence {
            Some(SourceEvidence::Present) => {
                format!("remaining unsatisfied {domain} requirement `{requirement}`")
            }
            Some(SourceEvidence::VerifiedAbsent) => {
                format!("missing {domain} requirement `{requirement}`")
            }
            Some(SourceEvidence::Unverified { .. }) => {
                format!("could not verify satisfaction of {domain} requirement `{requirement}`")
            }
            None => format!("unsatisfied {domain} requirement `{requirement}`"),
        };
        diagnostic.messages.push(DiagnosticMessage::Note(note));
    }
}

fn add_ambiguous_requirement_notes(
    sources: &SourceResolver<'_, '_>,
    diagnostic: &mut FindingDiagnostic,
    finding: &InterpretedFinding,
    heading: &str,
    normalized_name: &str,
) {
    let target = finding
        .callee
        .as_ref()
        .map_or(finding.function_path.as_str(), |target| {
            target.path.as_str()
        });
    diagnostic.messages.push(DiagnosticMessage::Note(format!(
        "`{target}` has multiple `# {heading}` requirements that normalize to `{normalized_name}`"
    )));
    for requirement in &finding.requirements {
        let label = format!(
            "`{}` normalizes to `{normalized_name}`",
            render_requirement(requirement)
        );
        if let Some(span) = sources.resolve(requirement.source_range.as_ref()).0 {
            diagnostic
                .messages
                .push(DiagnosticMessage::SpanLabel(span, label));
        } else {
            diagnostic.messages.push(DiagnosticMessage::Note(label));
        }
    }
}

fn unresolved_target_summary(site: UnresolvedCallSite, target: Option<&str>) -> String {
    let description = unresolved_target_description(site);
    target.map_or_else(
        || description.clone(),
        |target| format!("{description} ({target})"),
    )
}

fn unresolved_target_description(site: UnresolvedCallSite) -> String {
    let coverage = match site.coverage {
        UnresolvedCallCoverage::None => "unresolved",
        UnresolvedCallCoverage::Partial => "partially resolved",
    };
    let mechanism = match site.mechanism {
        UnresolvedCallMechanism::FunctionPointer => "function-pointer call target",
        UnresolvedCallMechanism::DynamicDispatch => "dynamic-dispatch call target",
        UnresolvedCallMechanism::GenericDispatch => "generic-dispatch call target",
        UnresolvedCallMechanism::Opaque => "opaque call target",
    };
    format!("{coverage} {mechanism}")
}

fn unresolved_coverage_note(site: UnresolvedCallSite, target: Option<&str>) -> String {
    let mechanism = match site.mechanism {
        UnresolvedCallMechanism::DynamicDispatch => "dynamic dispatch",
        UnresolvedCallMechanism::GenericDispatch => "generic dispatch",
        UnresolvedCallMechanism::FunctionPointer => "a function pointer",
        UnresolvedCallMechanism::Opaque => "an unresolved call target",
    };
    let subject = target.map_or_else(
        || String::from("this call"),
        |target| format!("the call to `{target}`"),
    );
    if site.coverage == UnresolvedCallCoverage::Partial {
        format!("{subject} uses {mechanism}; resolved implementations are checked separately")
    } else {
        format!("{subject} uses {mechanism}")
    }
}

fn unresolved_action(effect: &EffectMetadata, mechanism: UnresolvedCallMechanism) -> String {
    if matches!(
        mechanism,
        UnresolvedCallMechanism::DynamicDispatch | UnresolvedCallMechanism::GenericDispatch
    ) {
        return format!(
            "document caller-visible `# {}` obligations on the trait method declaration",
            effect.obligation
        );
    }
    String::from(
        "make the callee concrete or make its possible implementations available to analysis",
    )
}

fn adapt_incomplete(
    sources: &SourceResolver<'_, '_>,
    root: &InterpretationRoot,
    kind: FindingKind,
    domain: &str,
    reason: IncompleteReason,
) -> Finding {
    let IncompleteReason::MissingBody {
        function,
        path,
        source_range: range,
        sites,
    } = reason;
    let message = missing_body_diagnostic_message(&root.path, &path, domain);
    let reason = format!("{domain} analysis could not load the body for `{path}`");
    let (effect_span, source_error) = sources.resolve(range.as_ref());
    let root_span = sources.function_span(root.function);
    let mut diagnostic = FindingDiagnostic {
        span: if source_error.is_some() {
            None
        } else {
            root_span.or(effect_span)
        },
        second_primary_span: None,
        message,
        messages: Vec::new(),
    };
    if let Some(error) = source_error {
        diagnostic.messages.push(DiagnosticMessage::Note(format!(
            "the recorded source location was unavailable: {error}"
        )));
    }
    add_incomplete_reason_note(&mut diagnostic, Some(&path), effect_span, domain);
    add_root_trace_summary(
        &mut diagnostic,
        root,
        root_span,
        &format!("the function `{path}`, whose body could not be inspected for {domain} effects"),
    );
    Finding {
        root: Some(root.path.clone()),
        root_kind: Some(root.kind),
        root_span: root_span.map(|span| render_span(sources.tcx, span)),
        target: Some(path),
        span: effect_span.map(|span| render_span(sources.tcx, span)),
        owner: Some(sources.owner(function)),
        sink_span: sites
            .sink
            .as_ref()
            .and_then(|site| sources.resolve(site.source_range.as_ref()).0)
            .map(|span| render_span(sources.tcx, span)),
        ..Finding::new(kind, reason, diagnostic)
    }
    .with_source_order(
        range.as_ref().and_then(|range| sources.source_file(range)),
        range.as_ref(),
    )
}

fn add_incomplete_reason_note(
    diagnostic: &mut FindingDiagnostic,
    target: Option<&str>,
    effect_span: Option<Span>,
    domain: &str,
) {
    match (target, effect_span) {
        (Some(target), Some(span)) => {
            diagnostic.messages.push(DiagnosticMessage::SpanNote(
                span,
                format!("{domain} analysis could not continue through `{target}` here"),
            ));
        }
        (Some(target), None) => diagnostic.messages.push(DiagnosticMessage::Note(format!(
            "{domain} analysis could not continue through `{target}`"
        ))),
        (None, _) => {}
    }
}

fn missing_body_diagnostic_message(root: &str, target: &str, domain: &str) -> String {
    format!(
        "function `{root}` reaches `{target}`, whose body could not be checked for {domain} effects"
    )
}

fn add_root_trace_summary(
    diagnostic: &mut FindingDiagnostic,
    root: &InterpretationRoot,
    root_span: Option<Span>,
    destination: &str,
) {
    match root_span {
        Some(span) => diagnostic.messages.push(DiagnosticMessage::SpanNote(
            span,
            format!("this function can reach {destination}"),
        )),
        None => diagnostic.messages.push(DiagnosticMessage::Note(format!(
            "function `{}` can reach {destination}; its source location is unavailable",
            root.path
        ))),
    }
}

fn render_requirement(requirement: &ContractRequirementFact) -> String {
    if requirement.name.is_empty() {
        requirement.condition.clone()
    } else if requirement.condition.is_empty() {
        requirement.name.clone()
    } else {
        format!("{}: {}", requirement.name, requirement.condition)
    }
}

struct SourceResolver<'tcx, 'analysis> {
    tcx: TyCtxt<'tcx>,
    cache: CachedSourceMap<'tcx>,
    local: &'analysis ArtifactFacts,
    local_stable_crate_id: u64,
    dependencies: &'analysis ArtifactAnalysisGraph,
}

impl<'tcx, 'analysis> SourceResolver<'tcx, 'analysis> {
    fn new(
        tcx: TyCtxt<'tcx>,
        local: &'analysis ArtifactFacts,
        local_stable_crate_id: u64,
        dependencies: &'analysis ArtifactAnalysisGraph,
    ) -> Self {
        Self {
            tcx,
            cache: CachedSourceMap::new(tcx.sess.source_map()),
            local,
            local_stable_crate_id,
            dependencies,
        }
    }

    fn owner(&self, function: FunctionId) -> FindingOwner {
        let stable_crate_id = function.def_path_hash.stable_crate_id();
        if stable_crate_id == self.local_stable_crate_id {
            return FindingOwner {
                scope: OwnerScope::Workspace,
                crate_name: Some(self.tcx.crate_name(LOCAL_CRATE).to_string()),
            };
        }
        if let Some(artifact) = self
            .dependencies
            .artifact_info_by_stable_crate_id(stable_crate_id)
        {
            let scope = match artifact.scope {
                ArtifactScope::Workspace => OwnerScope::Workspace,
                ArtifactScope::Dependency => OwnerScope::Dependency,
            };
            return FindingOwner {
                scope,
                crate_name: Some(artifact.crate_name.clone()),
            };
        }
        let Some(crate_num) = self
            .tcx
            .crates(())
            .iter()
            .copied()
            .find(|crate_num| self.tcx.stable_crate_id(*crate_num).as_u64() == stable_crate_id)
        else {
            return FindingOwner {
                scope: OwnerScope::Unknown,
                crate_name: None,
            };
        };
        FindingOwner {
            scope: if extern_paths_are_toolchain(
                self.tcx.crate_extern_paths(crate_num),
                &self.tcx.sess.target_tlib_path.dir,
            ) {
                OwnerScope::Toolchain
            } else {
                OwnerScope::Unknown
            },
            crate_name: Some(self.tcx.crate_name(crate_num).to_string()),
        }
    }

    fn function_body(&self, function: FunctionId) -> Option<&FunctionFact> {
        self.local.function_body(function).or_else(|| {
            self.dependencies
                .artifacts()
                .find_map(|artifact| artifact.facts.defining_function_body(function))
        })
    }

    fn function_span(&self, function: FunctionId) -> Option<Span> {
        self.function_body(function)
            .and_then(|body| self.resolve(body.source_range.as_ref()).0)
    }

    fn resolve(&self, range: Option<&SourceRangeFact>) -> (Option<Span>, Option<String>) {
        let Some(range) = range else {
            return (None, None);
        };
        let Some(source) = self.source_file(range) else {
            return (
                None,
                Some(format!(
                    "source file identity `{}` is absent from the composed artifact graph",
                    range.file.as_str()
                )),
            );
        };
        match self.cache.span(source, range) {
            Ok(span) => (Some(span), None),
            Err(error) => (None, Some(error.to_string())),
        }
    }

    fn source_file(&self, range: &SourceRangeFact) -> Option<&SourceFileFact> {
        self.local
            .source_files
            .binary_search_by(|source| source.id.cmp(&range.file))
            .ok()
            .map(|index| &self.local.source_files[index])
            .or_else(|| {
                self.dependencies
                    .source_file(&range.file)
                    .map(|(_, source)| source)
            })
    }
}

fn extern_paths_are_toolchain(extern_paths: &[PathBuf], target_tlib_dir: &Path) -> bool {
    !extern_paths.is_empty()
        && extern_paths
            .iter()
            .all(|path| path.starts_with(target_tlib_dir))
}

#[cfg(test)]
mod tests {
    use crate::findings::{
        DiagnosticMessage, FindingDiagnostic, FindingKind, FindingOwner, OwnerScope, SourceEvidence,
    };
    use sniff_test_core::artifact::{
        ContractRequirementFact, EffectKey, FunctionId, StableDefPathHash,
        UnverifiedMarkerProbeReason,
    };
    use sniff_test_core::config::EffectDocMatching;
    use sniff_test_core::effects::EffectMetadata;
    use sniff_test_core::report_model::{
        EffectFindingClass, InterpretationRoot, InterpretedFinding, InterpretedFindingKind,
        InterpretedSites, UnresolvedCallCoverage, UnresolvedCallMechanism, UnresolvedCallSite,
    };
    use sniff_test_core::report_roots::ReportRootKind;
    use sniff_test_effects::{panic::Panic, safety::Safety};

    use super::{
        add_missing_requirement_notes, displayed_requirements, extern_paths_are_toolchain,
        external_justification_help, finding_description, missing_body_diagnostic_message,
        source_evidence_help, source_evidence_reason, unresolved_action, unresolved_coverage_note,
    };

    #[test]
    fn requirement_details_are_displayed_only_for_exact_matching() {
        let requirements = [
            ContractRequirementFact {
                name: String::from("valid"),
                condition: String::from("pointer is valid"),
                structural_path: vec![0],
                source_range: None,
            },
            ContractRequirementFact {
                name: String::from("aligned"),
                condition: String::from("pointer is aligned"),
                structural_path: vec![1],
                source_range: None,
            },
        ];
        let remaining = &requirements[1..];

        for (mode, expected_count) in [
            (EffectDocMatching::AnyJustification, 0),
            (EffectDocMatching::Exact, 1),
        ] {
            let visible = displayed_requirements(remaining, mode);
            assert_eq!(visible.len(), expected_count);
            let serialized = visible
                .iter()
                .map(super::render_requirement)
                .collect::<Vec<_>>();
            assert_eq!(serialized.len(), expected_count);

            let mut diagnostic = FindingDiagnostic {
                span: None,
                second_primary_span: None,
                message: String::new(),
                messages: Vec::new(),
            };
            add_missing_requirement_notes(
                &mut diagnostic,
                visible,
                "safety",
                Some(SourceEvidence::Present),
            );
            assert_eq!(diagnostic.messages.len(), expected_count);
        }

        assert_eq!(
            displayed_requirements(&requirements, EffectDocMatching::Exact).len(),
            2
        );
    }

    #[test]
    fn toolchain_owner_requires_nonempty_extern_paths_all_under_target_tlib() {
        let tlib = std::path::Path::new("/toolchain/lib/rustlib/target/lib");
        assert!(!extern_paths_are_toolchain(&[], tlib));
        assert!(extern_paths_are_toolchain(
            &[
                std::path::PathBuf::from("/toolchain/lib/rustlib/target/lib/libcore.rlib"),
                std::path::PathBuf::from("/toolchain/lib/rustlib/target/lib/liballoc.rlib"),
            ],
            tlib,
        ));
        assert!(!extern_paths_are_toolchain(
            &[
                std::path::PathBuf::from("/toolchain/lib/rustlib/target/lib/libcore.rlib"),
                std::path::PathBuf::from("/workspace/target/debug/deps/liblookalike.rlib"),
            ],
            tlib,
        ));
        assert!(!extern_paths_are_toolchain(
            &[std::path::PathBuf::from(
                "/toolchain/lib/rustlib/target/lib-other/libcore.rlib",
            )],
            tlib,
        ));
    }

    #[test]
    fn unverified_evidence_never_claims_a_missing_marker_or_external_source_edit() {
        let owner = FindingOwner {
            scope: OwnerScope::Dependency,
            crate_name: Some(String::from("dependency-safety")),
        };
        let evidence = SourceEvidence::Unverified {
            reason: UnverifiedMarkerProbeReason::NoUsableSourceSpan,
        };
        let reason = source_evidence_reason(
            "unsafe operation (raw pointer dereference)",
            &EffectMetadata::of::<Safety>(),
            &owner,
            evidence,
            false,
        );
        let help = source_evidence_help(&EffectMetadata::of::<Safety>(), &owner, evidence, false);
        let rendered = format!("{reason} {help}");

        assert!(rendered.contains("could not verify"));
        assert!(rendered.contains("no usable span was available for marker association"));
        assert!(!rendered.contains("missing"));
        assert!(!rendered.contains("no recorded"));
        assert!(!rendered.contains("add `// SAFETY:` above"));

        let mut diagnostic = FindingDiagnostic {
            span: None,
            second_primary_span: None,
            message: String::new(),
            messages: Vec::new(),
        };
        add_missing_requirement_notes(
            &mut diagnostic,
            &[ContractRequirementFact {
                name: String::from("valid"),
                condition: String::from("the pointer remains valid"),
                structural_path: vec![0],
                source_range: None,
            }],
            "safety",
            Some(evidence),
        );
        assert_eq!(
            diagnostic.messages,
            vec![DiagnosticMessage::Note(String::from(
                "could not verify satisfaction of safety requirement `valid: the pointer remains valid`"
            ))]
        );
    }

    #[test]
    fn dependency_absence_recommends_audit_and_local_justification() {
        let owner = FindingOwner {
            scope: OwnerScope::Dependency,
            crate_name: Some(String::from("dependency-panic")),
        };
        let reason = source_evidence_reason(
            "panic invocation to `dependency_panic::leaf`",
            &EffectMetadata::of::<Panic>(),
            &owner,
            SourceEvidence::VerifiedAbsent,
            false,
        );
        let audit_help = source_evidence_help(
            &EffectMetadata::of::<Panic>(),
            &owner,
            SourceEvidence::VerifiedAbsent,
            false,
        );
        let help = external_justification_help(
            &EffectMetadata::of::<Panic>(),
            SourceEvidence::VerifiedAbsent,
            false,
        );

        assert!(reason.contains("dependency crate `dependency-panic`"));
        assert!(reason.contains("no recorded `// PANIC:` justification"));
        assert!(audit_help.contains("audit"));
        assert_eq!(help, "justify this local call with `// PANIC:`");
    }

    #[test]
    fn partial_path_evidence_only_recommends_recording_remaining_requirements() {
        let help = external_justification_help(
            &EffectMetadata::of::<Safety>(),
            SourceEvidence::VerifiedAbsent,
            true,
        );

        assert!(help.contains("already discharges some `# Safety` requirements"));
        assert!(help.contains("record only the remaining requirements"));
        assert!(!help.contains("record a local `// SAFETY:` containment"));
    }

    #[test]
    fn present_evidence_describes_remaining_requirements() {
        let owner = FindingOwner {
            scope: OwnerScope::Workspace,
            crate_name: Some(String::from("app")),
        };

        assert!(
            source_evidence_reason(
                "safety-obligation call to `app::obligation`",
                &EffectMetadata::of::<Safety>(),
                &owner,
                SourceEvidence::Present,
                true,
            )
            .contains("remaining `# Safety` requirements")
        );
    }

    #[test]
    fn arbitrary_effect_metadata_drives_report_wording() {
        let effect = EffectMetadata {
            key: EffectKey::new("allocation"),
            obligation: "Allocations",
            justification: "ALLOCATION",
            uses_enclosing_scope_marker: false,
        };
        let owner = FindingOwner {
            scope: OwnerScope::Workspace,
            crate_name: Some(String::from("app")),
        };

        assert_eq!(
            source_evidence_reason(
                "heap allocation",
                &effect,
                &owner,
                SourceEvidence::VerifiedAbsent,
                false,
            ),
            "heap allocation has no recorded `// ALLOCATION:` justification"
        );
        assert_eq!(
            source_evidence_help(&effect, &owner, SourceEvidence::VerifiedAbsent, false),
            "add a local `// ALLOCATION:` justification after verifying allocation obligations"
        );
        assert_eq!(
            unresolved_action(&effect, UnresolvedCallMechanism::DynamicDispatch),
            "document caller-visible `# Allocations` obligations on the trait method declaration"
        );
    }

    #[test]
    fn panic_contracts_keep_documented_obligation_finding_kind() {
        let hash =
            serde_json::from_str::<StableDefPathHash>("\"00000000000000000000000000000001\"")
                .expect("test hash should deserialize");
        let function = FunctionId::generic(hash);
        let root = InterpretationRoot {
            function,
            path: String::from("app::root"),
            kind: ReportRootKind::Concrete,
        };
        let finding = InterpretedFinding {
            effect: sniff_test_core::effects::EffectMetadata::of::<Panic>(),
            kind: InterpretedFindingKind::DocumentedObligation,
            function,
            function_path: String::from("app::root"),
            callee: None,
            source_range: None,
            contract_source_range: None,
            marker_evidence: None,
            sites: InterpretedSites::default(),
            missing_requirements: Vec::new(),
            requirements: Vec::new(),
            trace_id: None,
            paths: Vec::new(),
        };

        let owner = FindingOwner {
            scope: OwnerScope::Workspace,
            crate_name: Some(String::from("app")),
        };
        let (kind, _, message) = finding_description(
            &finding,
            &root,
            Some("core::slice::first"),
            &owner,
            Some(SourceEvidence::VerifiedAbsent),
        );

        assert_eq!(
            kind,
            FindingKind::Effect {
                effect: String::from("panic"),
                finding: EffectFindingClass::DocumentedObligation,
                operation: None,
            }
        );
        assert_eq!(
            message,
            "call to `core::slice::first` with a documented `# Panics` obligation has no recorded `// PANIC:` justification"
        );
    }

    #[test]
    fn missing_body_diagnostics_name_the_reachable_target() {
        assert_eq!(
            missing_body_diagnostic_message("app::root", "dep::helper", "safety"),
            "function `app::root` reaches `dep::helper`, whose body could not be checked for safety effects"
        );
        assert_eq!(
            missing_body_diagnostic_message("app::root", "dep::helper", "allocation"),
            "function `app::root` reaches `dep::helper`, whose body could not be checked for allocation effects"
        );
    }

    #[test]
    fn unresolved_coverage_notes_describe_dispatch_without_internal_analysis_terms() {
        let dynamic = UnresolvedCallSite {
            coverage: UnresolvedCallCoverage::None,
            mechanism: UnresolvedCallMechanism::DynamicDispatch,
        };
        let function_pointer = UnresolvedCallSite {
            coverage: UnresolvedCallCoverage::None,
            mechanism: UnresolvedCallMechanism::FunctionPointer,
        };
        let partial_generic = UnresolvedCallSite {
            coverage: UnresolvedCallCoverage::Partial,
            mechanism: UnresolvedCallMechanism::GenericDispatch,
        };
        assert_eq!(
            unresolved_coverage_note(dynamic, Some("app::Runner::run")),
            "the call to `app::Runner::run` uses dynamic dispatch"
        );
        assert_eq!(
            unresolved_coverage_note(function_pointer, None),
            "this call uses a function pointer"
        );
        assert_eq!(
            unresolved_coverage_note(partial_generic, Some("app::Runner::run")),
            "the call to `app::Runner::run` uses generic dispatch; resolved implementations are checked separately"
        );
        assert_eq!(
            unresolved_action(&EffectMetadata::of::<Safety>(), dynamic.mechanism),
            "document caller-visible `# Safety` obligations on the trait method declaration"
        );
    }
}
