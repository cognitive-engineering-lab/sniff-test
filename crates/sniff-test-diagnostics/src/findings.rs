//! Canonical findings and the single lint-policy resolution boundary.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::path::Path;

use rustc_data_structures::fx::FxHasher;
use rustc_middle::ty::TyCtxt;
use rustc_span::Span;
use serde::Serialize;
use sniff_test_core::artifact::{
    MarkerEvidenceState, SourceFileFact, SourceRangeFact, UnverifiedMarkerProbeReason,
};
use sniff_test_core::config::{LintLevel, ReportRootSet, SniffTestConfig};
use sniff_test_core::effects::Effect;
use sniff_test_core::report_model::{EffectFindingClass, UnresolvedCallSite};
use sniff_test_core::report_roots::{MissingReportRoot, ReportRootKind};
use toml::Spanned;

use super::diagnostics::{empty_report_roots_diagnostic, missing_report_root_diagnostic};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Finding {
    #[serde(flatten)]
    pub kind: FindingKind,
    /// Selects this diagnostic for `--explain`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(rename = "anchor-span", skip_serializing_if = "Option::is_none")]
    pub sink_span: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification_span: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_kind: Option<ReportRootKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_span: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<FindingOwner>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_evidence: Option<SourceEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved_call: Option<UnresolvedCallSite>,
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_requirements: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<String>,
    #[serde(skip)]
    pub diagnostic: FindingDiagnostic,
    #[serde(skip)]
    pub source_order: Option<FindingSourceOrder>,
    #[serde(skip)]
    pub effect_span: Option<Span>,
    #[serde(skip)]
    pub justification_marker: Option<String>,
    #[serde(skip)]
    pub effect_display: Option<String>,
}

impl Finding {
    /// The obligation represented by a finding that item lint levels may control.
    #[must_use]
    pub fn unmet_item_effect(&self) -> Option<(&str, &str)> {
        match (&self.kind, self.root.as_deref()) {
            (
                FindingKind::Effect {
                    effect,
                    finding:
                        EffectFindingClass::ConcreteOperation
                        | EffectFindingClass::ConcreteInvocation
                        | EffectFindingClass::DocumentedObligation,
                    ..
                },
                Some(root),
            ) => Some((root, effect)),
            _ => None,
        }
    }

    #[must_use]
    pub fn new(kind: FindingKind, reason: String, diagnostic: FindingDiagnostic) -> Self {
        Self {
            kind,
            trace_id: None,
            sink_span: None,
            justification_span: None,
            root: None,
            root_kind: None,
            root_span: None,
            function: None,
            target: None,
            span: None,
            owner: None,
            source_evidence: None,
            unresolved_call: None,
            reason,
            missing_requirements: Vec::new(),
            requirements: Vec::new(),
            diagnostic,
            source_order: None,
            effect_span: None,
            justification_marker: None,
            effect_display: None,
        }
    }

    #[must_use]
    pub fn with_source_order(
        mut self,
        source: Option<&SourceFileFact>,
        range: Option<&SourceRangeFact>,
    ) -> Self {
        self.source_order = FindingSourceOrder::new(source, range);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct FindingOwner {
    pub scope: OwnerScope,
    #[serde(rename = "crate")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OwnerScope {
    Workspace,
    Dependency,
    Toolchain,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum SourceEvidence {
    Present,
    VerifiedAbsent,
    Unverified { reason: UnverifiedMarkerProbeReason },
}

impl From<MarkerEvidenceState> for SourceEvidence {
    fn from(evidence: MarkerEvidenceState) -> Self {
        match evidence {
            MarkerEvidenceState::Present => Self::Present,
            MarkerEvidenceState::VerifiedAbsent => Self::VerifiedAbsent,
            MarkerEvidenceState::Unverified(reason) => Self::Unverified { reason },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FindingSourceOrder {
    filename: String,
    source_file: String,
    byte_start: u64,
    byte_end: u64,
}

impl FindingSourceOrder {
    fn new(source: Option<&SourceFileFact>, range: Option<&SourceRangeFact>) -> Option<Self> {
        range.map(|range| Self {
            filename: source.map_or_else(
                || range.file.as_str().to_owned(),
                |source| source.filename.clone(),
            ),
            source_file: range.file.as_str().to_owned(),
            byte_start: range.byte_start,
            byte_end: range.byte_end,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedFinding {
    pub level: LintLevel,
    #[serde(flatten)]
    pub finding: Finding,
}

#[must_use]
pub fn resolve_findings(
    findings: Vec<Finding>,
    config: &SniffTestConfig,
    effects: &[Box<dyn Effect + '_>],
    item_lints: &BTreeMap<(String, String), LintLevel>,
) -> Vec<ResolvedFinding> {
    let effect_index = effects
        .iter()
        .map(|effect| (effect.key().as_str(), effect.as_ref()))
        .collect::<BTreeMap<_, _>>();
    let mut resolved = findings
        .into_iter()
        .filter_map(|finding| {
            let level = match finding.unmet_item_effect() {
                Some((root, effect)) => item_lints
                    .get(&(root.to_owned(), effect.to_owned()))
                    .copied()
                    .unwrap_or_else(|| finding.lint_level(config, &effect_index)),
                _ => finding.lint_level(config, &effect_index),
            };
            (!level.is_allow()).then_some(ResolvedFinding { level, finding })
        })
        .collect::<Vec<_>>();
    resolved.sort_by(|left, right| compare_findings(&left.finding, &right.finding));
    resolved
}

#[must_use]
pub fn aggregate_human_findings(findings: &[ResolvedFinding]) -> Vec<ResolvedFinding> {
    let hashes = BuildHasherDefault::<FxHasher>::default();
    aggregate_human_findings_with(
        findings,
        |finding| hashes.hash_one(HumanSourceFingerprint(finding)),
        same_human_source,
    )
}

/// Consume canonical findings when human output is the only remaining use.
#[must_use]
pub fn aggregate_human_findings_owned(findings: Vec<ResolvedFinding>) -> Vec<ResolvedFinding> {
    let hashes = BuildHasherDefault::<FxHasher>::default();
    aggregate_human_findings_iter_with(
        findings.into_iter().map(Cow::Owned),
        |finding| hashes.hash_one(HumanSourceFingerprint(finding)),
        same_human_source,
    )
}

fn aggregate_human_findings_with(
    findings: &[ResolvedFinding],
    fingerprint: impl FnMut(&ResolvedFinding) -> u64,
    matches: impl FnMut(&ResolvedFinding, &ResolvedFinding) -> bool,
) -> Vec<ResolvedFinding> {
    aggregate_human_findings_iter_with(findings.iter().map(Cow::Borrowed), fingerprint, matches)
}

fn aggregate_human_findings_iter_with<'a>(
    findings: impl IntoIterator<Item = Cow<'a, ResolvedFinding>>,
    mut fingerprint: impl FnMut(&ResolvedFinding) -> u64,
    mut matches: impl FnMut(&ResolvedFinding, &ResolvedFinding) -> bool,
) -> Vec<ResolvedFinding> {
    let mut groups = Vec::<(ResolvedFinding, bool)>::new();
    let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
    for finding in findings {
        let candidates = (is_source_finding(&finding.finding.kind)
            && finding.finding.source_order.is_some())
        .then(|| buckets.entry(fingerprint(&finding)).or_default());
        let matching = candidates.as_ref().and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|&index| matches(&groups[index].0, &finding))
        });
        // Equality keeps report roots separate, so every group has at most
        // its representative's root. Retain only the missing-sink flag.
        let root_without_sink =
            finding.finding.root.is_some() && finding.finding.sink_span.is_none();
        if let Some(index) = matching {
            let (representative, group_root_without_sink) = &mut groups[index];
            *group_root_without_sink |= root_without_sink;
            let mut messages = representative.finding.diagnostic.messages.clone();
            extend_unique_messages(&mut messages, &finding.finding.diagnostic.messages);
            representative.finding.diagnostic.messages = messages;
        } else {
            if let Some(candidates) = candidates {
                candidates.push(groups.len());
            }
            groups.push((finding.into_owned(), root_without_sink));
        }
    }

    let mut findings = groups
        .into_iter()
        .map(|(mut finding, root_without_sink)| {
            if is_source_finding(&finding.finding.kind) {
                let has_local_primary = place_source_diagnostic(&mut finding.finding);
                let has_reachability_note = finding
                    .finding
                    .diagnostic
                    .messages
                    .iter()
                    .any(is_compact_reachability_note);
                compact_human_diagnostic_paths(&mut finding.finding);
                if !has_local_primary
                    && !has_reachability_note
                    && root_without_sink
                    && let Some(root) = &finding.finding.root
                {
                    let note = DiagnosticMessage::Note(format!(
                        "reachable from local report root: `{}`",
                        compact_function_name(root)
                    ));
                    if !finding.finding.diagnostic.messages.contains(&note) {
                        finding.finding.diagnostic.messages.push(note);
                    }
                }
            }
            // Keep the relative order of notes and of suggested actions, but
            // let readers follow the source trail before choosing a fix.
            finding
                .finding
                .diagnostic
                .messages
                .sort_by_key(DiagnosticMessage::is_help);
            finding
        })
        .collect::<Vec<_>>();
    fold_operation_diagnostics(&mut findings);
    findings
}

fn fold_operation_diagnostics(findings: &mut Vec<ResolvedFinding>) {
    let mut groups = HashMap::new();
    for (index, resolved) in findings.iter().enumerate() {
        let finding = &resolved.finding;
        if let FindingKind::Effect {
            finding: EffectFindingClass::ConcreteOperation | EffectFindingClass::ConcreteInvocation,
            operation: Some(operation),
            ..
        } = &finding.kind
            && let Some(site) = &finding.source_order
        {
            groups
                .entry((site, resolved.level, &finding.diagnostic))
                .or_insert_with(Vec::new)
                .push((index, operation.as_str()));
        }
    }

    let mut notes = Vec::new();
    let mut keep = vec![true; findings.len()];
    for group in groups.into_values() {
        let mut operations: Vec<_> = group.iter().map(|&(_, operation)| operation).collect();
        operations.sort_unstable();
        operations.dedup();
        if operations.len() > 1 {
            let names = operations.join(", ").replace('-', " ");
            notes.push((group[0].0, format!("effect operations: {names}")));
            for &(index, _) in &group[1..] {
                keep[index] = false;
            }
        }
    }
    if notes.is_empty() {
        return;
    }
    for (index, note) in notes {
        let messages = &mut findings[index].finding.diagnostic.messages;
        let position = messages.partition_point(|message| !message.is_help());
        messages.insert(position, DiagnosticMessage::Note(note));
    }
    let mut keep = keep.into_iter();
    findings.retain(|_| keep.next().unwrap());
}

fn extend_unique_messages(messages: &mut Vec<DiagnosticMessage>, additional: &[DiagnosticMessage]) {
    for message in additional {
        if !messages.contains(message) {
            messages.push(message.clone());
        }
    }
}

fn is_compact_reachability_note(message: &DiagnosticMessage) -> bool {
    matches!(message, DiagnosticMessage::Note(note) if note.starts_with("reachable from `"))
}

/// Fields compared by `same_human_source`, all invariant when a group's
/// representative is replaced. Collisions still undergo the full comparison.
struct HumanSourceFingerprint<'a>(&'a ResolvedFinding);

impl Hash for HumanSourceFingerprint<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.level.hash(state);
        let finding = &self.0.finding;
        finding.kind.hash(state);
        finding.trace_id.hash(state);
        finding.source_order.hash(state);
        finding.root.hash(state);
        finding.function.hash(state);
        finding.target.hash(state);
        finding.span.hash(state);
        finding.owner.hash(state);
        finding.source_evidence.hash(state);
        finding.reason.hash(state);
        finding.justification_span.hash(state);
        finding.sink_span.hash(state);
        finding.missing_requirements.hash(state);
        finding.requirements.hash(state);
    }
}

fn same_human_source(left: &ResolvedFinding, right: &ResolvedFinding) -> bool {
    is_source_finding(&left.finding.kind)
        && is_source_finding(&right.finding.kind)
        && left.finding.source_order.is_some()
        && left.level == right.level
        && left.finding.kind == right.finding.kind
        && left.finding.trace_id == right.finding.trace_id
        && left.finding.source_order == right.finding.source_order
        && left.finding.root == right.finding.root
        && left.finding.function == right.finding.function
        && left.finding.target == right.finding.target
        && left.finding.span == right.finding.span
        && left.finding.owner == right.finding.owner
        && left.finding.source_evidence == right.finding.source_evidence
        && left.finding.reason == right.finding.reason
        && left.finding.justification_span == right.finding.justification_span
        && left.finding.sink_span == right.finding.sink_span
        && left.finding.missing_requirements == right.finding.missing_requirements
        && left.finding.requirements == right.finding.requirements
}

fn place_source_diagnostic(finding: &mut Finding) -> bool {
    if let (Some(root), FindingKind::Effect { effect, .. }) =
        (finding.root.as_deref(), &finding.kind)
    {
        if !is_effect_source_finding(&finding.kind) {
            return false;
        }
        finding.diagnostic.message = format!("function `{root}` may have {effect} effect");
        finding.diagnostic.second_primary_span = None;
        return finding.diagnostic.span.is_some();
    }
    false
}

fn compact_human_diagnostic_paths(finding: &mut Finding) {
    let mut paths = finding
        .root
        .iter()
        .filter_map(|path| {
            let compact = compact_function_name(path);
            (path.as_str() != compact).then(|| (path.clone(), compact.to_owned()))
        })
        .collect::<Vec<_>>();
    paths.extend(
        finding
            .target
            .iter()
            .chain(finding.function.iter())
            .filter(|path| finding.root.as_ref() != Some(*path))
            .map(|path| (path.clone(), compact_function_name(path).to_owned()))
            .filter(|(path, compact)| path != compact),
    );

    for (path, compact) in &mut paths {
        *path = format!("`{path}`");
        *compact = format!("`{compact}`");
    }
    compact_quoted_paths(&mut finding.diagnostic.message, &paths);
    for message in &mut finding.diagnostic.messages {
        let text = match message {
            DiagnosticMessage::Note(text)
            | DiagnosticMessage::SpanNote(_, text)
            | DiagnosticMessage::SpanLabel(_, text)
            | DiagnosticMessage::SpanHelp(_, text)
            | DiagnosticMessage::Help(text)
            | DiagnosticMessage::AlternativeHelp(text)
            | DiagnosticMessage::SpanAlternativeHelp(_, text) => text,
        };
        compact_quoted_paths(text, &paths);
    }
}

fn compact_quoted_paths(text: &mut String, paths: &[(String, String)]) {
    for (path, compact) in paths {
        if text.contains(path.as_str()) {
            *text = text.replace(path.as_str(), compact);
        }
    }
}

#[must_use]
pub fn compact_function_name(path: &str) -> &str {
    top_level_path_segments(path)
        .last()
        .copied()
        .unwrap_or(path)
}

pub(crate) fn top_level_path_segments(path: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut angle_depth = 0_u32;
    let bytes = path.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'<' => angle_depth += 1,
            b'>' => angle_depth = angle_depth.saturating_sub(1),
            b':' if angle_depth == 0
                && bytes.get(index + 1) == Some(&b':')
                && bytes.get(index + 2) != Some(&b'<') =>
            {
                segments.push(&path[start..index]);
                index += 1;
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    segments.push(&path[start..]);
    segments
}

pub(crate) fn is_source_finding(kind: &FindingKind) -> bool {
    !matches!(
        kind,
        FindingKind::Effect {
            finding: EffectFindingClass::AnalysisIncomplete
                | EffectFindingClass::UnresolvedCallTarget,
            ..
        } | FindingKind::EmptyReportRoots
            | FindingKind::MissingReportRoot
    )
}

pub(crate) fn is_effect_source_finding(kind: &FindingKind) -> bool {
    matches!(
        kind,
        FindingKind::Effect {
            finding: EffectFindingClass::ConcreteOperation
                | EffectFindingClass::ConcreteInvocation
                | EffectFindingClass::DocumentedObligation,
            ..
        }
    )
}

fn compare_findings(left: &Finding, right: &Finding) -> std::cmp::Ordering {
    left.root
        .cmp(&right.root)
        .then_with(|| {
            report_root_kind_order(left.root_kind).cmp(&report_root_kind_order(right.root_kind))
        })
        .then_with(|| left.root_span.cmp(&right.root_span))
        .then_with(|| finding_domain_order(&left.kind).cmp(&finding_domain_order(&right.kind)))
        .then_with(|| left.sink_span.cmp(&right.sink_span))
        .then_with(|| left.source_order.cmp(&right.source_order))
        .then_with(|| left.kind.cmp(&right.kind))
        .then_with(|| left.function.cmp(&right.function))
        .then_with(|| left.target.cmp(&right.target))
        .then_with(|| left.span.cmp(&right.span))
        .then_with(|| left.owner.cmp(&right.owner))
        .then_with(|| left.source_evidence.cmp(&right.source_evidence))
        .then_with(|| left.unresolved_call.cmp(&right.unresolved_call))
        .then_with(|| left.reason.cmp(&right.reason))
        .then_with(|| left.missing_requirements.cmp(&right.missing_requirements))
        .then_with(|| left.requirements.cmp(&right.requirements))
        .then_with(|| left.justification_span.cmp(&right.justification_span))
}

fn finding_domain_order(kind: &FindingKind) -> u8 {
    match kind {
        FindingKind::Effect { .. } => 2,
        FindingKind::EmptyReportRoots | FindingKind::MissingReportRoot => 3,
    }
}

const fn report_root_kind_order(kind: Option<ReportRootKind>) -> u8 {
    match kind {
        None => 0,
        Some(ReportRootKind::Concrete) => 1,
        Some(ReportRootKind::Generic) => 2,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FindingDiagnostic {
    pub span: Option<Span>,
    pub second_primary_span: Option<Span>,
    pub message: String,
    pub messages: Vec<DiagnosticMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DiagnosticMessage {
    /// Request one shared footer without copying its text into every finding.
    Note(String),
    SpanNote(Span, String),
    SpanLabel(Span, String),
    Help(String),
    SpanHelp(Span, String),
    AlternativeHelp(String),
    SpanAlternativeHelp(Span, String),
}

impl DiagnosticMessage {
    fn is_help(&self) -> bool {
        matches!(
            self,
            Self::Help(_)
                | Self::SpanHelp(_, _)
                | Self::AlternativeHelp(_)
                | Self::SpanAlternativeHelp(_, _)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    tag = "kind"
)]
pub enum FindingKind {
    Effect {
        effect: String,
        finding: EffectFindingClass,
        #[serde(skip_serializing_if = "Option::is_none")]
        operation: Option<String>,
    },
    EmptyReportRoots,
    MissingReportRoot,
}

impl FindingKind {
    #[must_use]
    pub fn lint_code(&self) -> String {
        let (domain, lint) = match self {
            Self::Effect {
                effect,
                finding,
                operation,
                ..
            } => {
                let lint = operation.clone().unwrap_or_else(|| match finding {
                    EffectFindingClass::ConcreteOperation => String::from("operation"),
                    EffectFindingClass::ConcreteInvocation => String::from("invocation"),
                    EffectFindingClass::UndocumentedInvocation => {
                        String::from("undocumented-invocation")
                    }
                    EffectFindingClass::DocumentedObligation => {
                        String::from("documented-obligation")
                    }
                    EffectFindingClass::UnresolvedCallTarget => {
                        String::from("unresolved-call-target")
                    }
                    EffectFindingClass::AmbiguousMarker => String::from("ambiguous-marker"),
                    EffectFindingClass::AmbiguousRequirement => {
                        String::from("ambiguous-requirement")
                    }
                    EffectFindingClass::AnalysisIncomplete => String::from("analysis-incomplete"),
                });
                (effect.as_str(), lint)
            }
            Self::EmptyReportRoots => ("analysis", String::from("empty-report-roots")),
            Self::MissingReportRoot => ("analysis", String::from("missing-report-root")),
        };
        format!("sniff-test::{domain}::{lint}")
    }
}

impl Finding {
    fn lint_level(
        &self,
        config: &SniffTestConfig,
        effects: &BTreeMap<&str, &dyn Effect>,
    ) -> LintLevel {
        match &self.kind {
            FindingKind::Effect {
                effect,
                finding,
                operation,
            } => {
                let domain = effects
                    .get(effect.as_str())
                    .unwrap_or_else(|| panic!("finding references unselected effect `{effect}`"));
                let policy = domain.config();
                match finding {
                    EffectFindingClass::ConcreteOperation => {
                        policy.operation_lint(operation.as_deref())
                    }
                    EffectFindingClass::UndocumentedInvocation => {
                        config.analysis.lints.undocumented_effect_invocation
                    }
                    EffectFindingClass::ConcreteInvocation
                    | EffectFindingClass::DocumentedObligation => {
                        policy.finding_lints().concrete_invocation
                    }
                    EffectFindingClass::UnresolvedCallTarget => {
                        policy.effective_coverage().unresolved_call_target
                    }
                    EffectFindingClass::AmbiguousMarker => policy.finding_lints().ambiguous_marker,
                    EffectFindingClass::AmbiguousRequirement => {
                        policy.finding_lints().ambiguous_requirement
                    }
                    EffectFindingClass::AnalysisIncomplete => {
                        policy.effective_coverage().analysis_incomplete
                    }
                }
            }
            FindingKind::EmptyReportRoots | FindingKind::MissingReportRoot => LintLevel::Warn,
        }
    }
}

#[must_use]
pub fn collect_report_root_findings(
    tcx: TyCtxt<'_>,
    manifest_path: &Path,
    empty_report_roots: bool,
    missing_roots: &[MissingReportRoot],
    report_roots: &Spanned<ReportRootSet>,
    crate_name: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if empty_report_roots {
        findings.push(Finding::new(
            FindingKind::EmptyReportRoots,
            format!(
                "`[analysis].report-roots = {}` selected no functions in `{crate_name}`",
                report_roots.get_ref().description()
            ),
            empty_report_roots_diagnostic(tcx, manifest_path, report_roots, crate_name),
        ));
    }
    findings.extend(missing_roots.iter().map(|root| Finding {
        target: Some(root.path.clone()),
        ..Finding::new(
            FindingKind::MissingReportRoot,
            String::from("configured report root was not found"),
            missing_report_root_diagnostic(tcx, manifest_path, root),
        )
    }));
    findings
}
