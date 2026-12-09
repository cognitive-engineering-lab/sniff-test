//! Render and emit one analyzed artifact's results.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rustc_middle::ty::TyCtxt;
use sniff_test_core::artifact::EffectKey;
use sniff_test_core::config::{LintLevel, SniffTestConfig};
use sniff_test_core::effects::Effect;
use sniff_test_core::report_model::EffectFindingClass;

use crate::diagnostics::{emit_finding_diagnostic, emit_footer_note};
use crate::findings::{
    Finding, FindingKind, ResolvedFinding, aggregate_human_findings,
    aggregate_human_findings_owned, is_effect_source_finding, resolve_findings,
};
use crate::report::{AnalysisArtifactReport, REPORT_FORMAT_VERSION, ReportArtifact};

pub fn emit_tool_error(tcx: TyCtxt<'_>, message: impl Into<String>) {
    let diagnostic = tcx.dcx().struct_err(message.into());
    let _ = diagnostic.emit();
}

#[must_use]
pub fn build_report_with_item_lints(
    crate_name: String,
    rustc_version: String,
    config: &SniffTestConfig,
    effects: &[Box<dyn Effect + '_>],
    findings: Vec<Finding>,
    item_lints: &BTreeMap<(String, String), LintLevel>,
) -> AnalysisArtifactReport {
    AnalysisArtifactReport {
        reason: String::from("sniff-test-artifact"),
        format_version: REPORT_FORMAT_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        rustc_version,
        artifact: ReportArtifact { crate_name },
        findings: resolve_findings(findings, config, effects, item_lints),
    }
}

/// `explicit_effects` are the user's `-e` flags, repeated in the explain hint.
pub fn emit_human_diagnostics(
    tcx: TyCtxt<'_>,
    report: &AnalysisArtifactReport,
    explicit_effects: &[EffectKey],
) {
    emit_human_findings(
        tcx,
        aggregate_human_findings(&report.findings),
        Some(explicit_effects),
    );
}

pub fn emit_human_diagnostics_owned(
    tcx: TyCtxt<'_>,
    report: AnalysisArtifactReport,
    explicit_effects: &[EffectKey],
) {
    emit_human_findings(
        tcx,
        aggregate_human_findings_owned(report.findings),
        Some(explicit_effects),
    );
}

/// Emit the findings selected by `--explain`. Returns whether any traced
/// finding was emitted.
#[must_use]
pub fn emit_explanation(tcx: TyCtxt<'_>, report: AnalysisArtifactReport) -> bool {
    let findings = aggregate_human_findings_owned(report.findings);
    let explained = findings
        .iter()
        .any(|finding| finding.finding.trace_id.is_some());
    emit_human_findings(tcx, findings, None);
    explained
}

fn emit_human_findings(
    tcx: TyCtxt<'_>,
    human_findings: Vec<ResolvedFinding>,
    explain_hint_effects: Option<&[EffectKey]>,
) {
    let incomplete_notice = incomplete_notice(&human_findings);
    let has_trace_id = human_findings
        .iter()
        .any(|finding| finding.finding.trace_id.is_some());
    for finding in human_findings {
        emit_finding_diagnostic(
            tcx,
            finding.level,
            &finding.finding.kind.lint_code(),
            finding.finding.diagnostic,
            !is_effect_source_finding(&finding.finding.kind),
            finding.finding.trace_id.as_deref(),
        );
    }
    if let Some(notice) = incomplete_notice {
        emit_footer_note(tcx, &notice);
    }
    if has_trace_id && let Some(effects) = explain_hint_effects {
        emit_footer_note(tcx, &explain_hint(effects));
    }
}

fn explain_hint(explicit_effects: &[EffectKey]) -> String {
    let mut flags = String::new();
    for effect in explicit_effects {
        let _ = write!(flags, " -e {}", effect.as_str());
    }
    format!("run `cargo sniff-test{flags} --explain <trace-id>` to list every execution path")
}

fn incomplete_notice(findings: &[ResolvedFinding]) -> Option<String> {
    let incomplete = findings
        .iter()
        .filter_map(|resolved| match &resolved.finding.kind {
            FindingKind::Effect {
                effect,
                finding: EffectFindingClass::AnalysisIncomplete,
                ..
            } => Some((
                resolved.finding.root.as_deref().unwrap_or("unknown root"),
                effect.as_str(),
                resolved.finding.reason.as_str(),
            )),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [(root, effect, reason)] = incomplete.as_slice() else {
        let affected = incomplete
            .iter()
            .map(|(root, effect, _)| (*root, *effect))
            .collect::<BTreeSet<_>>();
        if affected.is_empty() {
            return None;
        }
        return Some(format!(
            "sniff-test analysis is incomplete for {} root/effect pairs; findings may be partial (see analysis-incomplete diagnostics above)",
            affected.len()
        ));
    };
    Some(format!(
        "sniff-test analysis is incomplete for `{root}` ({effect}): {reason}; findings may be partial"
    ))
}

pub fn emit_json_report(report: &AnalysisArtifactReport) {
    match serde_json::to_string(report) {
        Ok(report) => println!("{report}"),
        Err(error) => eprintln!("sniff-test: failed to encode JSON report: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use sniff_test_core::artifact::EffectKey;

    use super::explain_hint;

    #[test]
    fn explain_hint_preserves_explicit_effect_flags() {
        assert_eq!(
            explain_hint(&[]),
            "run `cargo sniff-test --explain <trace-id>` to list every execution path"
        );
        assert_eq!(
            explain_hint(&[EffectKey::new("safety"), EffectKey::new("panic")]),
            "run `cargo sniff-test -e safety -e panic --explain <trace-id>` to list every execution path"
        );
    }
}
