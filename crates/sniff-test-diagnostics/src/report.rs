//! Workspace-only JSON analysis report types.

use rustc_middle::ty::TyCtxt;
use serde::Serialize;

use super::findings::ResolvedFinding;

pub const REPORT_FORMAT_VERSION: u32 = 25;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AnalysisArtifactReport {
    pub reason: String,
    pub format_version: u32,
    pub tool_version: String,
    pub rustc_version: String,
    pub artifact: ReportArtifact,
    pub findings: Vec<ResolvedFinding>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ReportArtifact {
    pub crate_name: String,
}

#[must_use]
pub fn render_span(tcx: TyCtxt<'_>, span: rustc_span::Span) -> String {
    tcx.sess.source_map().span_to_diagnostic_string(span)
}
