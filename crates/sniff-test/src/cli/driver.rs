//! Per-rustc-unit analysis orchestration.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::Context;
use rustc_middle::ty::TyCtxt;
use rustc_session::config::CrateType;
use sniff_test_core::artifact::{EffectKey, StableDefPathHash};
use sniff_test_core::artifact_cache::ArtifactScope;
use sniff_test_core::config::SniffTestConfig;
use sniff_test_core::effects::EffectSelection;
use sniff_test_core::namespace::canonical_namespace;
use sniff_test_core::report::TraceProjection;
use sniff_test_core::report_roots::select_report_roots_with_items;
use sniff_test_effects::selected_effect_objects;

use super::args::{CrateOutputScope, MessageFormat, SniffTestArgs};
use super::lints::{collect_item_lints, fulfill_item_expectations};
use super::plugin::rustc_version;
use sniff_test_diagnostics::findings::{collect_report_root_findings, trace_root_codes};
use sniff_test_diagnostics::interpretation::interpret_workspace;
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
    let cli_effects = sniff_test_effects::registered_keys()
        .into_iter()
        .filter(|key| args.effects.selects(key))
        .collect::<BTreeSet<_>>();
    let mut item_effects: BTreeMap<String, BTreeSet<EffectKey>> = BTreeMap::new();
    for (root, effect) in item_lints.levels.keys() {
        item_effects
            .entry(root.clone())
            .or_default()
            .insert(EffectKey::new(effect));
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
    // Cacheable units must extract before root selection so their cached
    // compiler facts retain the same session-visible policy aliases.
    let early_selection = (output_scope == CrateOutputScope::Workspace
        && !sniff_test_core::analysis::has_loadable_crate_output(tcx.crate_types()))
    .then(|| select_report_roots_with_items(tcx, &config.analysis, &item_lints.roots));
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
    ) {
        Ok(Some(analysis)) => analysis,
        Ok(None) => return,
        Err(error) => {
            emit_tool_error(tcx, error);
            return;
        }
    };
    let mut selection = early_selection.unwrap_or_else(|| {
        select_report_roots_with_items(tcx, &config.analysis, &item_lints.roots)
    });
    let root_codes = match trace_root_codes(selection.roots.iter().map(|root| {
        (
            canonical_namespace(tcx, root.def_id()),
            StableDefPathHash::from_def_id(tcx, root.def_id()).local_hash(),
        )
    })) {
        Ok(codes) => codes,
        Err(error) => {
            emit_tool_error(tcx, error);
            return;
        }
    };
    if let Some(trace_id) = &args.explain {
        let prefix = &trace_id[..4];
        selection.roots.retain(|root| {
            root_codes
                .get(&canonical_namespace(tcx, root.def_id()))
                .is_some_and(|code| code == prefix)
        });
        if selection.roots.is_empty() {
            return;
        }
    }
    let crate_name = analysis.crate_name.clone();
    let emit_diagnostics = args.under_cargo || args.message_format == MessageFormat::Human;
    let projection = if args.explain.is_some()
        || (args.message_format == MessageFormat::Human && !config.analysis.show_full_stack_trace)
    {
        TraceProjection::Compact
    } else {
        TraceProjection::Full
    };
    let interpret = |projection| {
        interpret_workspace(
            tcx,
            &analysis.facts,
            analysis.local_stable_crate_id,
            &analysis.dependencies,
            metadata_loader,
            &selection.roots,
            config,
            projection,
            package.version.as_deref(),
            &effects,
            &cli_effects,
            &item_effects,
        )
    };
    let interpreted_findings = match interpret(projection) {
        Ok(findings) => findings,
        Err(error) => {
            emit_tool_error(tcx, format!("failed to trace effects: {error}"));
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
    findings.extend(interpreted_findings);
    if args.explain.is_none() {
        fulfill_item_expectations(tcx, &item_lints.expectations, &findings);
    }
    let mut report = build_report_with_item_lints(
        crate_name,
        rustc_version,
        config,
        &effects,
        findings,
        &item_lints.levels,
        &root_codes,
    );
    if let Some(trace_id) = &args.explain {
        if let Some(selected) = report
            .findings
            .iter_mut()
            .find(|item| item.finding.trace_id.as_ref() == Some(trace_id))
            && let Some(ticket) = selected.finding.witness
        {
            let replay = match interpret(TraceProjection::Replay(ticket)) {
                Ok(findings) => findings,
                Err(error) => {
                    emit_tool_error(tcx, format!("failed to replay effect: {error}"));
                    return;
                }
            };
            let original = &selected.finding;
            let Some(mut finding) = replay.into_iter().find(|candidate| {
                candidate.witness == Some(ticket)
                    && candidate.root == original.root
                    && candidate.kind == original.kind
                    && candidate.reason == original.reason
                    && candidate.source_order == original.source_order
                    && candidate.target == original.target
                    && candidate.requirements == original.requirements
                    && candidate.missing_requirements == original.missing_requirements
            }) else {
                emit_tool_error(tcx, "the selected diagnostic witness could not be replayed");
                return;
            };
            finding.trace_id = selected.finding.trace_id.take();
            selected.finding = finding;
        }
        if emit_explanation(tcx, &report, trace_id)
            && let Some(marker) = &args.explain_match_marker
            && let Err(error) = std::fs::write(marker, "matched")
        {
            emit_tool_error(tcx, format!("failed to record explained trace: {error}"));
        }
        return;
    }
    if args.message_format == MessageFormat::Json {
        if emit_diagnostics {
            emit_human_diagnostics(tcx, &report, &args.explicit_effects);
        }
        emit_json_report(&report);
    } else if emit_diagnostics {
        emit_human_diagnostics_owned(tcx, report, &args.explicit_effects);
    }
}

impl CrateOutputScope {
    #[must_use]
    const fn artifact_scope(self) -> ArtifactScope {
        match self {
            Self::Workspace => ArtifactScope::Workspace,
            Self::Dependency => ArtifactScope::Dependency,
        }
    }

    pub(crate) fn current(args: &SniffTestArgs) -> anyhow::Result<Self> {
        if !args.under_cargo {
            return Ok(args.direct_scope);
        }
        let cargo_manifest = std::env::var_os("CARGO_MANIFEST_PATH")
            .map(|path| {
                let path = PathBuf::from(path);
                path.canonicalize().with_context(|| {
                    format!("failed to canonicalize Cargo manifest {}", path.display())
                })
            })
            .transpose()?;
        Ok(Self::from_manifest_paths(
            &args.workspace_manifests,
            cargo_manifest.as_deref(),
            std::env::var_os("CARGO_PRIMARY_PACKAGE").is_some(),
        ))
    }

    #[must_use]
    fn from_manifest_paths(
        workspace_manifests: &[PathBuf],
        cargo_manifest: Option<&Path>,
        primary_package: bool,
    ) -> Self {
        // Membership comes from `cargo metadata`, plumbed by the frontend;
        // path prefixes would demote out-of-dir members and promote vendored
        // crates. CARGO_PRIMARY_PACKAGE is only the wrapper-mode fallback
        // when the frontend has no member list.
        let is_workspace_crate = match cargo_manifest {
            Some(manifest) if !workspace_manifests.is_empty() => {
                workspace_manifests.iter().any(|member| member == manifest)
            }
            _ => primary_package,
        };
        if is_workspace_crate {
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

pub(crate) fn load_config(
    args: &SniffTestArgs,
) -> Result<SniffTestConfig, Box<sniff_test_core::config::ConfigError>> {
    let path = args.manifest_path();
    let mut config = if path.exists() {
        SniffTestConfig::from_manifest_path_with_effects(
            path,
            sniff_test_effects::registered_effect_configs(),
        )
        .map_err(Box::new)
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
    use std::path::{Path, PathBuf};

    use rustc_session::config::CrateType;

    use sniff_test_core::artifact_cache::ArtifactScope;

    use super::CrateOutputScope;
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

    #[test]
    fn output_scope_classifies_workspace_dependency_and_fallback_crates() {
        let members = [
            PathBuf::from("/repo/crates/sniff-test/Cargo.toml"),
            PathBuf::from("/shared/utils/Cargo.toml"),
        ];

        assert_eq!(
            CrateOutputScope::from_manifest_paths(
                &members,
                Some(Path::new("/repo/crates/sniff-test/Cargo.toml")),
                false,
            ),
            CrateOutputScope::Workspace
        );
        assert_eq!(
            CrateOutputScope::from_manifest_paths(
                &members,
                Some(Path::new("/shared/utils/Cargo.toml")),
                false,
            ),
            CrateOutputScope::Workspace
        );
        assert_eq!(
            CrateOutputScope::from_manifest_paths(
                &members,
                Some(Path::new("/repo/vendor/foo/Cargo.toml")),
                false,
            ),
            CrateOutputScope::Dependency
        );
        assert_eq!(
            CrateOutputScope::from_manifest_paths(
                &members,
                Some(Path::new(
                    "/home/user/.cargo/registry/src/index.crates.io/hashbrown/Cargo.toml",
                )),
                true,
            ),
            CrateOutputScope::Dependency
        );
        assert_eq!(
            CrateOutputScope::from_manifest_paths(&[], None, true),
            CrateOutputScope::Workspace
        );
        assert_eq!(
            CrateOutputScope::from_manifest_paths(
                &[],
                Some(Path::new("/repo/crates/sniff-test/Cargo.toml")),
                false,
            ),
            CrateOutputScope::Dependency
        );
        assert_eq!(
            CrateOutputScope::Workspace.artifact_scope(),
            ArtifactScope::Workspace
        );
        assert_eq!(
            CrateOutputScope::Dependency.artifact_scope(),
            ArtifactScope::Dependency
        );
    }
}
