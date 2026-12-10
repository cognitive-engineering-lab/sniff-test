//! Per-rustc-unit analysis orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use rustc_hir::def_id::LOCAL_CRATE;
use rustc_middle::ty::TyCtxt;
use rustc_session::config::CrateType;
use sniff_test_core::analysis::{
    AnalyzedArtifact, LocalFacts, has_loadable_crate_output, save_local_facts,
};
use sniff_test_core::artifact::EffectKey;
use sniff_test_core::artifact_cache::ArtifactScope;
use sniff_test_core::config::SniffTestConfig;
use sniff_test_core::effects::{Effect, EffectSelection};
use sniff_test_core::namespace::canonical_namespace;
use sniff_test_core::report::ExplainRecord;
use sniff_test_core::report_model::TraceId;
use sniff_test_core::report_roots::select_report_roots_with_items;
use sniff_test_effects::selected_effect_objects;

use super::args::{CrateOutputScope, ExplainTarget, MessageFormat, SniffTestArgs};
use super::explain_index::{ExplainUnit, SavedExplainRecord, records_dir, saved_facts_path};
use super::lints::{collect_item_lints, fulfill_item_expectations};
use super::plugin::{SNIFF_TEST_RUN_ID_ENV, rustc_version, stable_hash};
use sniff_test_diagnostics::findings::{Finding, FindingKind, collect_report_root_findings};
use sniff_test_diagnostics::interpretation::{
    WorkspaceInterpretation, explain_finding, interpret_workspace,
};
use sniff_test_diagnostics::output::{
    build_report_with_item_lints, emit_explanation, emit_human_diagnostics,
    emit_human_diagnostics_owned, emit_json_report, emit_tool_error,
};

#[allow(
    clippy::too_many_lines,
    reason = "the rustc callback is intentionally linear extraction, tracing, and reporting orchestration"
)]
pub(crate) fn analyze_crate(
    tcx: TyCtxt<'_>,
    args: &SniffTestArgs,
    config: &SniffTestConfig,
    output_scope: CrateOutputScope,
    metadata_loader: &dyn rustc_metadata::creader::MetadataLoader,
    rustc_args: &[String],
) {
    let package = if args.under_cargo {
        sniff_test_core::analysis::PackageProvenance {
            manifest_dir: std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from),
            version: std::env::var("CARGO_PKG_VERSION")
                .ok()
                .filter(|version| !version.trim().is_empty()),
        }
    } else {
        sniff_test_core::analysis::PackageProvenance::default()
    };
    let rustc_version = rustc_version();
    let item_lints = collect_item_lints(tcx);
    let effects = selected_effect_objects(&EffectSelection::all(), config);
    // A replayed explanation traces only the effect its trace ID belongs to.
    let explained_effect = |key: &EffectKey| {
        args.explain_target
            .as_ref()
            .is_none_or(|target| &target.effect == key)
    };
    let cli_effects = sniff_test_effects::registered_keys()
        .into_iter()
        .filter(|key| args.effects.selects(key) && explained_effect(key))
        .collect::<BTreeSet<_>>();
    let mut item_effects: BTreeMap<String, BTreeSet<EffectKey>> = BTreeMap::new();
    for (root, effect) in item_lints.levels.keys() {
        let effect = EffectKey::new(effect);
        if explained_effect(&effect) {
            item_effects.entry(root.clone()).or_default().insert(effect);
        }
    }
    let extraction_effects = if output_scope == CrateOutputScope::Dependency {
        selected_effect_objects(&EffectSelection::all(), config)
    } else {
        let keys = cli_effects
            .iter()
            .cloned()
            .chain(item_effects.values().flatten().cloned());
        selected_effect_objects(&EffectSelection::only(keys), config)
    };
    let select_roots = || {
        let mut selection =
            select_report_roots_with_items(tcx, &config.analysis, &item_lints.roots);
        if let Some(target) = &args.explain_target {
            selection
                .roots
                .retain(|root| canonical_namespace(tcx, root.def_id()) == target.root);
        }
        selection
    };
    // Cacheable units must extract before root selection so their cached
    // compiler facts retain the same session-visible policy aliases.
    let early_selection = (output_scope == CrateOutputScope::Workspace
        && !sniff_test_core::analysis::has_loadable_crate_output(tcx.crate_types()))
    .then(select_roots);
    let saved_facts = args.explain_records.as_deref().map(saved_facts_path);
    let analysis = match sniff_test_core::analysis::analyze_artifact(
        tcx,
        &args.cache_dir(),
        output_scope.artifact_scope(),
        &rustc_version,
        &extraction_effects,
        early_selection
            .as_ref()
            .map_or(&[], |selection| selection.roots.as_slice()),
        &package,
        if args.explain_target.is_some() {
            LocalFacts::Replay {
                saved: saved_facts.as_deref(),
            }
        } else {
            LocalFacts::Extract
        },
    ) {
        Ok(Some(analysis)) => analysis,
        Ok(None) => return,
        Err(error) => {
            emit_tool_error(tcx, error);
            return;
        }
    };
    let crate_name = analysis.crate_name.clone();
    let emit_diagnostics = args.under_cargo || args.message_format == MessageFormat::Human;
    let mut selection = early_selection;
    let interpret = |roots: &[_]| {
        interpret_workspace(
            tcx,
            &analysis.facts,
            analysis.local_stable_crate_id,
            &analysis.dependencies,
            metadata_loader,
            roots,
            config,
            package.version.as_deref(),
            &effects,
            &cli_effects,
            &item_effects,
        )
        .map_err(|error| format!("failed to trace effects: {error}"))
    };
    if let Some(id) = args.explain() {
        let findings = match explained_findings(tcx, args, config, &effects, &analysis, id, || {
            interpret(&selection.take().unwrap_or_else(select_roots).roots)
        }) {
            Ok(findings) => findings,
            Err(error) => {
                emit_tool_error(tcx, error);
                return;
            }
        };
        let report = build_report_with_item_lints(
            crate_name,
            rustc_version,
            config,
            &effects,
            findings,
            &item_lints.levels,
        );
        let explained = emit_explanation(tcx, report);
        match &args.explain_match_marker {
            Some(marker) if explained => {
                if let Err(error) = std::fs::write(marker, "matched") {
                    emit_tool_error(tcx, format!("failed to record explained trace: {error}"));
                }
            }
            // Under Cargo the frontend reports a miss once for all units.
            None if !explained && !args.under_cargo => emit_tool_error(
                tcx,
                format!(
                    "trace ID `{}` was not found in this analysis",
                    args.explain.as_deref().unwrap_or_default()
                ),
            ),
            _ => {}
        }
        return;
    }
    let selection = selection.unwrap_or_else(select_roots);
    let interpreted = match interpret(&selection.roots) {
        Ok(interpreted) => interpreted,
        Err(error) => {
            emit_tool_error(tcx, error);
            return;
        }
    };
    let empty_report_roots = selection.roots.is_empty() && selection.missing_roots.is_empty();
    let mut findings = collect_report_root_findings(
        tcx,
        &args.manifest_path(),
        empty_report_roots,
        &selection.missing_roots,
        &config.analysis.report_roots,
        &crate_name,
    );
    findings.extend(interpreted.findings);
    if args.under_cargo
        && output_scope == CrateOutputScope::Workspace
        && let Some(dir) = &args.explain_index_dir
        && let Err(error) = record_explain_unit(
            tcx,
            args,
            rustc_args,
            &findings,
            &analysis,
            &interpreted.explanations,
            dir,
        )
    {
        emit_tool_error(
            tcx,
            format!("failed to record traces for --explain: {error:#}"),
        );
    }
    fulfill_item_expectations(tcx, &item_lints.expectations, &findings);
    let report = build_report_with_item_lints(
        crate_name,
        rustc_version,
        config,
        &effects,
        findings,
        &item_lints.levels,
    );
    if args.message_format == MessageFormat::Json {
        if emit_diagnostics {
            emit_human_diagnostics(tcx, &report, &args.explicit_effects);
        }
        emit_json_report(&report);
    } else if emit_diagnostics {
        emit_human_diagnostics_owned(tcx, report, &args.explicit_effects);
    }
}

/// Findings to print for `--explain <id>`: from the record the replayed run
/// saved when it is still current, otherwise from analyzing this unit now.
fn explained_findings(
    tcx: TyCtxt<'_>,
    args: &SniffTestArgs,
    config: &SniffTestConfig,
    effects: &[Box<dyn Effect + '_>],
    analysis: &AnalyzedArtifact,
    id: TraceId,
    interpret: impl FnOnce() -> Result<WorkspaceInterpretation, String>,
) -> Result<Vec<Finding>, String> {
    let explain = |record: &ExplainRecord, effect: &EffectKey| {
        let effect = effects.iter().find(|candidate| candidate.key() == effect)?;
        explain_finding(
            tcx,
            &analysis.facts,
            analysis.local_stable_crate_id,
            &analysis.dependencies,
            record,
            id,
            effect.metadata(),
            config.analysis.effect_doc_matching,
        )
    };
    if let (Some(records), Some(target)) = (&args.explain_records, &args.explain_target)
        && let Some(record) = SavedExplainRecord::read_current(
            records,
            &target.effect,
            &analysis.local_sources.iter().cloned().collect(),
            &analysis.dependencies.direct_dependency_ids().collect(),
        )
        && let Some(findings) = explain(&record, &target.effect)
    {
        return Ok(findings);
    }
    let interpreted = interpret()?;
    Ok(interpreted
        .explanations
        .iter()
        .find_map(|(effect, record)| explain(record, effect))
        .unwrap_or_default())
}

/// Record this unit's invocation and trace IDs so `--explain` can replay it,
/// with what explaining each trace needs without analyzing the unit again.
fn record_explain_unit(
    tcx: TyCtxt<'_>,
    args: &SniffTestArgs,
    rustc_args: &[String],
    findings: &[Finding],
    analysis: &AnalyzedArtifact,
    explanations: &BTreeMap<EffectKey, ExplainRecord>,
    dir: &Path,
) -> anyhow::Result<()> {
    let traces = findings
        .iter()
        .filter_map(|finding| {
            let FindingKind::Effect { effect, .. } = &finding.kind else {
                return None;
            };
            let target = ExplainTarget {
                root: finding.root.clone()?,
                effect: EffectKey::new(effect),
            };
            Some((finding.trace_id.clone()?, target))
        })
        .collect();
    let env_names = tcx
        .sess
        .env_depinfo
        .borrow()
        .iter()
        .map(|(name, _)| name.to_string())
        .collect::<Vec<_>>();
    let identity = format!(
        "{}\0{}\0{:?}\0{}",
        std::env::var("CARGO_MANIFEST_PATH").unwrap_or_default(),
        tcx.crate_name(LOCAL_CRATE),
        tcx.crate_types(),
        rustc_args.iter().any(|arg| arg == "--test"),
    );
    let key = stable_hash(identity.as_bytes());
    let run =
        std::env::var(SNIFF_TEST_RUN_ID_ENV).unwrap_or_else(|_| std::process::id().to_string());
    let records = records_dir(dir, key, &run);
    std::fs::create_dir_all(&records)
        .with_context(|| format!("failed to create {}", records.display()))?;
    if !has_loadable_crate_output(tcx.crate_types()) {
        save_local_facts(
            &saved_facts_path(&records),
            &analysis.rustc_version,
            &analysis.facts,
        )
        .map_err(anyhow::Error::msg)?;
    }
    let sources = analysis
        .local_sources
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let dependencies = analysis
        .dependencies
        .direct_dependency_ids()
        .collect::<BTreeSet<_>>();
    for (effect, record) in explanations {
        SavedExplainRecord::new(sources.clone(), dependencies.clone(), record.clone())
            .write(&records, effect)?;
    }
    let unit = ExplainUnit::new(rustc_args, env_names, args, traces, records)?;
    unit.write(dir, key)
}

impl CrateOutputScope {
    #[must_use]
    const fn artifact_scope(self) -> ArtifactScope {
        match self {
            Self::Workspace => ArtifactScope::Workspace,
            Self::Dependency => ArtifactScope::Dependency,
        }
    }

    pub(crate) fn current(args: &SniffTestArgs) -> Self {
        if !args.under_cargo {
            return args.direct_scope;
        }
        if std::env::var_os("CARGO_PRIMARY_PACKAGE").is_some() {
            Self::Workspace
        } else {
            Self::Dependency
        }
    }
}

pub(crate) fn is_proc_macro(tcx: TyCtxt<'_>) -> bool {
    // Proc macros execute while compiling their consumers; they do not ship as
    // runtime code whose effects belong in the consumer's invocation graph.
    tcx.crate_types().contains(&CrateType::ProcMacro)
}

pub(crate) fn load_config(args: &SniffTestArgs) -> Result<SniffTestConfig, ()> {
    let path = args.manifest_path();
    let mut config = if path.exists() {
        SniffTestConfig::from_manifest_path_with_effects(
            path,
            sniff_test_effects::registered_effect_configs(),
        )
        .map_err(|error| super::config_diagnostic::emit(&error, args.color))
    } else {
        Ok(SniffTestConfig {
            effects: sniff_test_effects::registered_effect_configs(),
            ..SniffTestConfig::default()
        })
    }?;
    if !args.source_crates.is_empty() {
        config.analysis.source_crates = Some(args.source_crates.clone());
        config
            .warnings
            .retain(|warning| warning.field != "analysis.source-crates");
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use rustc_session::config::CrateType;

    use sniff_test_core::analysis::{describe_candidate_crates, has_loadable_crate_output};

    #[test]
    fn ambiguous_loaded_crates_render_human_crate_names() {
        assert_eq!(
            describe_candidate_crates(&[String::from("alpha"), String::from("beta")]),
            "matched 2 loaded crates: `alpha`, `beta`"
        );
    }

    #[test]
    fn only_rust_linkable_crate_types_receive_persisted_cache_identities() {
        for crate_type in [
            CrateType::Executable,
            CrateType::StaticLib,
            CrateType::Cdylib,
            CrateType::Sdylib,
        ] {
            assert!(
                !has_loadable_crate_output(&[crate_type]),
                "{crate_type:?} must be interpreted in memory"
            );
        }
        for crate_type in [CrateType::Rlib, CrateType::Dylib, CrateType::ProcMacro] {
            assert!(
                has_loadable_crate_output(&[crate_type]),
                "{crate_type:?} needs a persisted identity"
            );
        }
        assert!(has_loadable_crate_output(&[
            CrateType::Executable,
            CrateType::Rlib,
        ]));
    }
}
