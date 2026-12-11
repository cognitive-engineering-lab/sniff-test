//! Resolution of source-located synthetic contract documentation.

use std::collections::BTreeMap;
use std::fmt;

use rustc_middle::ty::TyCtxt;
use rustc_span::source_map::SourceMap;

use crate::artifact::{
    ArtifactFacts, DefinitionSourceFact, SourceFileFact, SourceRangeFact, StableDefPathHash,
};
use crate::compiler::source::{CachedSourceError, CachedSourceMap};
use crate::contracts::{ContractDocOverrides, SourceContractSelector};
use crate::effects::EffectMetadata;
use crate::source_justifications::SourceJustificationOverrides;
use crate::source_markers::override_justifications;
use crate::workspace::ArtifactAnalysisGraph;

/// Crate/version provenance paired with the policy-neutral facts it owns.
#[derive(Clone, Copy)]
pub struct ContractSourceArtifact<'a> {
    pub(crate) stable_crate_id: u64,
    pub(crate) crate_name: &'a str,
    pub(crate) package_version: Option<&'a str>,
    pub(crate) facts: &'a ArtifactFacts,
}

/// Interpretation-time policy overlays. Dependency caches remain unchanged.
#[derive(Default)]
pub struct ResolvedSourceOverrides {
    pub contracts: BTreeMap<StableDefPathHash, ResolvedSourceContractOverride>,
    pub(crate) justifications: SourceJustificationOverrides,
}

/// Resolves rustdoc replacements and source-local justification injections.
pub fn resolve_source_overrides(
    tcx: TyCtxt<'_>,
    overrides: &ContractDocOverrides,
    local: ContractSourceArtifact<'_>,
    dependencies: &ArtifactAnalysisGraph,
    effects: &[EffectMetadata],
) -> Result<ResolvedSourceOverrides, SourceOverrideError> {
    let mut artifacts = vec![local];
    artifacts.extend(dependencies.artifacts().map(|dependency| {
        ContractSourceArtifact::new(
            dependency.artifact.id.stable_crate_id,
            &dependency.artifact.crate_name,
            dependency.artifact.package_version.as_deref(),
            &dependency.facts,
        )
    }));
    resolve_source_overrides_for_artifacts(
        tcx.sess.source_map(),
        overrides.source_entries(),
        &artifacts,
        effects,
    )
}

/// Every `[overrides.crates]` source entry selects its source files the same
/// way; the entry's text then decides whether it carries justifications for
/// the selected lines or a contract for the definition starting there.
pub(crate) fn resolve_source_overrides_for_artifacts<'e>(
    source_map: &SourceMap,
    entries: impl IntoIterator<Item = (&'e SourceContractSelector, &'e str)>,
    artifacts: &[ContractSourceArtifact<'_>],
    effects: &[EffectMetadata],
) -> Result<ResolvedSourceOverrides, SourceOverrideError> {
    let sources = CachedSourceMap::new(source_map);
    let mut resolved = ResolvedSourceOverrides::default();
    for (selector, text) in entries {
        let selected = selected_sources(selector, artifacts)?;
        let justifications = override_justifications(text, effects)
            .map_err(|message| selector_error(selector, format!(": {message}")))?;
        if let Some(justifications) = justifications {
            for (artifact, source) in selected {
                let range = selected_lines(source_map, &sources, source, selector)?;
                resolved.justifications.insert(
                    artifact.stable_crate_id,
                    selector,
                    &range,
                    &justifications,
                )?;
            }
        } else {
            insert_contract(&mut resolved.contracts, &sources, selector, text, &selected)?;
        }
    }
    Ok(resolved)
}

impl<'a> ContractSourceArtifact<'a> {
    #[must_use]
    pub const fn new(
        stable_crate_id: u64,
        crate_name: &'a str,
        package_version: Option<&'a str>,
        facts: &'a ArtifactFacts,
    ) -> Self {
        Self {
            stable_crate_id,
            crate_name,
            package_version,
            facts,
        }
    }
}

/// One source override after it has been resolved to a stable definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedSourceContractOverride {
    selector: SourceContractSelector,
    markdown: String,
    source_range: SourceRangeFact,
}

impl ResolvedSourceContractOverride {
    #[must_use]
    pub fn markdown(&self) -> &str {
        &self.markdown
    }

    #[must_use]
    pub const fn source_range(&self) -> &SourceRangeFact {
        &self.source_range
    }
}

type SelectedSource<'a> = (ContractSourceArtifact<'a>, &'a SourceFileFact);

/// The selector's file in every artifact of the selected crate version. One
/// logical path must name the same contents everywhere it is selected.
fn selected_sources<'a>(
    selector: &SourceContractSelector,
    artifacts: &[ContractSourceArtifact<'a>],
) -> Result<Vec<SelectedSource<'a>>, SourceOverrideError> {
    let crates = artifacts
        .iter()
        .filter(|artifact| artifact.crate_name == selector.crate_name())
        .collect::<Vec<_>>();
    if crates
        .iter()
        .any(|artifact| artifact.package_version.is_none())
    {
        return Err(SourceOverrideError::new(format!(
            "cannot resolve source override {} because the matching crate's package version is unavailable",
            describe_selector(selector)
        )));
    }
    let mut selected = BTreeMap::new();
    for artifact in crates
        .into_iter()
        .filter(|artifact| artifact.package_version == Some(selector.version()))
    {
        for source in &artifact.facts.source_files {
            if source.logical_path.as_deref() == Some(selector.path()) {
                selected.insert((artifact.stable_crate_id, &source.id), (*artifact, source));
            }
        }
    }
    let selected = selected.into_values().collect::<Vec<_>>();
    if let Some((_, first)) = selected.first()
        && selected.iter().any(|(_, source)| {
            source.content_hash != first.content_hash || source.byte_len != first.byte_len
        })
    {
        return Err(selector_error(
            selector,
            " matched different source contents",
        ));
    }
    Ok(selected)
}

fn source_start(
    sources: &CachedSourceMap<'_>,
    source: &SourceFileFact,
) -> Result<rustc_span::Span, CachedSourceError> {
    sources.span(
        source,
        &SourceRangeFact {
            file: source.id.clone(),
            byte_start: 0,
            byte_end: 0,
        },
    )
}

fn selected_lines(
    source_map: &SourceMap,
    sources: &CachedSourceMap<'_>,
    source: &SourceFileFact,
    selector: &SourceContractSelector,
) -> Result<SourceRangeFact, SourceOverrideError> {
    let span = source_start(sources, source).map_err(|error| {
        SourceOverrideError::new(format!(
            "cannot resolve source override {}: {error}",
            describe_selector(selector)
        ))
    })?;
    let file = source_map.lookup_source_file(span.lo());
    let start = usize::try_from(selector.start_line() - 1).expect("source line fits usize");
    let end = usize::try_from(selector.end_line() - 1).expect("source line fits usize");
    if file.get_line(start).is_none() || file.get_line(end).is_none() {
        return Err(selector_error(selector, " is outside the source file"));
    }
    Ok(SourceRangeFact {
        file: source.id.clone(),
        byte_start: u64::from((file.line_bounds(start).start - file.start_pos).0),
        byte_end: u64::from((file.line_bounds(end).end - file.start_pos).0),
    })
}

/// Contracts come from cached definition facts, so a source that is gone from
/// disk may still be selected; one that changed on disk may not.
fn insert_contract(
    resolved: &mut BTreeMap<StableDefPathHash, ResolvedSourceContractOverride>,
    sources: &CachedSourceMap<'_>,
    selector: &SourceContractSelector,
    markdown: &str,
    selected: &[SelectedSource<'_>],
) -> Result<(), SourceOverrideError> {
    if selected.is_empty() {
        return Ok(());
    }
    for (_, source) in selected {
        if let Err(error) = source_start(sources, source)
            && !error.is_absent_from_disk()
        {
            return Err(SourceOverrideError::new(format!(
                "cannot resolve source override {}: {error}",
                describe_selector(selector)
            )));
        }
    }
    let candidates = selected
        .iter()
        .flat_map(|&(artifact, source)| {
            artifact
                .facts
                .definitions
                .iter()
                .filter(move |definition| {
                    definition.source_range.file == source.id
                        && (selector.start_line()..=selector.end_line())
                            .contains(&definition.start_line)
                })
                .map(move |definition| DefinitionCandidate {
                    artifact,
                    definition,
                    source,
                })
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Err(selector_error(selector, " matched no definition"));
    }
    if !candidates_are_equivalent(&candidates) {
        return Err(selector_error(
            selector,
            format!(
                " matched multiple definitions: {}",
                describe_candidates(&candidates)
            ),
        ));
    }
    for candidate in candidates {
        if let Some(previous) = resolved.get(&candidate.definition.definition) {
            return Err(SourceOverrideError::new(format!(
                "overlapping source overrides {} and {} both match `{}`",
                describe_selector(&previous.selector),
                describe_selector(selector),
                candidate.definition.display_path
            )));
        }
        resolved.insert(
            candidate.definition.definition,
            ResolvedSourceContractOverride {
                selector: selector.clone(),
                markdown: markdown.to_owned(),
                source_range: candidate.definition.source_range.clone(),
            },
        );
    }
    Ok(())
}

fn candidates_are_equivalent(candidates: &[DefinitionCandidate<'_>]) -> bool {
    let Some(first) = candidates.first() else {
        return false;
    };
    let equivalence_key = first.equivalence_key();
    let mut definitions_per_artifact = BTreeMap::new();
    candidates.iter().all(|candidate| {
        candidate.equivalence_key() == equivalence_key
            && definitions_per_artifact
                .insert(
                    candidate.artifact.stable_crate_id,
                    candidate.definition.definition,
                )
                .is_none_or(|definition| definition == candidate.definition.definition)
    })
}

struct DefinitionCandidate<'a> {
    artifact: ContractSourceArtifact<'a>,
    definition: &'a DefinitionSourceFact,
    source: &'a SourceFileFact,
}

impl DefinitionCandidate<'_> {
    fn equivalence_key(&self) -> DefinitionEquivalenceKey<'_> {
        DefinitionEquivalenceKey {
            display_path: &self.definition.display_path,
            start_line: self.definition.start_line,
            byte_start: self.definition.source_range.byte_start,
            byte_end: self.definition.source_range.byte_end,
            content_hash: &self.source.content_hash,
            byte_len: self.source.byte_len,
        }
    }
}

#[derive(PartialEq, Eq)]
struct DefinitionEquivalenceKey<'a> {
    display_path: &'a str,
    start_line: u32,
    byte_start: u64,
    byte_end: u64,
    content_hash: &'a str,
    byte_len: u64,
}

fn selector_error(
    selector: &SourceContractSelector,
    detail: impl fmt::Display,
) -> SourceOverrideError {
    SourceOverrideError::new(format!(
        "source override {}{detail}",
        describe_selector(selector)
    ))
}

pub(crate) fn describe_selector(selector: &SourceContractSelector) -> String {
    format!(
        "`{}:{}/{}:{}:{}`",
        selector.crate_name(),
        selector.version(),
        selector.path(),
        selector.start_line(),
        selector.end_line()
    )
}

fn describe_candidates(candidates: &[DefinitionCandidate<'_>]) -> String {
    let mut descriptions = candidates
        .iter()
        .map(|candidate| {
            format!(
                "`{}` at {}:{}",
                candidate.definition.display_path,
                candidate
                    .source
                    .logical_path
                    .as_deref()
                    .unwrap_or("<unknown>"),
                candidate.definition.start_line
            )
        })
        .collect::<Vec<_>>();
    descriptions.sort();
    descriptions.dedup();
    descriptions.join(", ")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceOverrideError {
    message: String,
}

impl SourceOverrideError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SourceOverrideError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SourceOverrideError {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rustc_span::source_map::{FilePathMapping, SourceMap};

    use super::{
        ContractSourceArtifact, ResolvedSourceContractOverride, SourceOverrideError,
        resolve_source_overrides_for_artifacts,
    };
    use crate::artifact::{
        ArtifactFacts, DefinitionSourceFact, SourceFileFact, SourceFileId, SourceRangeFact,
        StableDefPathHash,
    };
    use crate::contracts::{ContractDocOverrides, SourceContractSelector};

    fn definition(stable_crate_id: u64, local_hash: u64) -> StableDefPathHash {
        serde_json::from_str(&format!("\"{stable_crate_id:016x}{local_hash:016x}\""))
            .expect("stable definition hash")
    }

    fn source_range(file: &SourceFileId, start: u64, end: u64) -> SourceRangeFact {
        SourceRangeFact {
            file: file.clone(),
            byte_start: start,
            byte_end: end,
        }
    }

    fn facts(
        stable_crate_id: u64,
        path: &str,
        content_hash: &str,
        definitions: &[(&str, u64, u32, u64, u64)],
    ) -> ArtifactFacts {
        let file = SourceFileId::new(format!("source-{stable_crate_id}"));
        ArtifactFacts::with_definitions(
            Vec::new(),
            vec![SourceFileFact {
                id: file.clone(),
                filename: format!("/checkout/{stable_crate_id}/{path}"),
                logical_path: Some(path.to_owned()),
                content_hash: content_hash.to_owned(),
                byte_len: 4_096,
            }],
            definitions
                .iter()
                .map(
                    |(display_path, local_hash, line, start, end)| DefinitionSourceFact {
                        definition: definition(stable_crate_id, *local_hash),
                        display_path: (*display_path).to_owned(),
                        source_range: source_range(&file, *start, *end),
                        start_line: *line,
                    },
                )
                .collect(),
        )
    }

    fn overrides(entries: &[(&str, &str, &str, &str)]) -> ContractDocOverrides {
        let source_entries = entries
            .iter()
            .map(|(crate_name, version, location, markdown)| {
                (
                    SourceContractSelector::parse(*crate_name, *version, location)
                        .expect("valid selector"),
                    (*markdown).to_owned(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        ContractDocOverrides::with_source_entries(Vec::new(), source_entries)
            .expect("no namespace globs")
    }

    fn resolve(
        overrides: &ContractDocOverrides,
        artifacts: &[ContractSourceArtifact<'_>],
    ) -> Result<BTreeMap<StableDefPathHash, ResolvedSourceContractOverride>, SourceOverrideError>
    {
        let effects = crate::effects::selected_effects(&crate::effects::EffectSelection::default());
        rustc_span::create_default_session_globals_then(|| {
            resolve_source_overrides_for_artifacts(
                &SourceMap::new(FilePathMapping::empty()),
                overrides.source_entries(),
                artifacts,
                &effects,
            )
            .map(|resolved| resolved.contracts)
        })
    }

    #[test]
    fn source_override_selects_exact_version_and_definition_start_line() {
        let selected = facts(
            1,
            "src/lib.rs",
            "hash-a",
            &[
                ("sample::selected", 10, 12, 100, 140),
                ("sample::adjacent", 11, 20, 200, 240),
            ],
        );
        let other_version = facts(
            2,
            "src/lib.rs",
            "hash-b",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let configured = overrides(&[("sample", "1.0.0", "src/lib.rs:10:15", "# Panics")]);
        let artifacts = [
            ContractSourceArtifact::new(1, "sample", Some("1.0.0"), &selected),
            ContractSourceArtifact::new(2, "sample", Some("2.0.0"), &other_version),
        ];

        let resolved =
            resolve(&configured, &artifacts).expect("one exact source definition should resolve");

        assert_eq!(resolved.len(), 1);
        assert_eq!(
            resolved
                .get(&definition(1, 10))
                .expect("selected definition")
                .markdown(),
            "# Panics"
        );
        assert!(!resolved.contains_key(&definition(1, 11)));
        assert!(!resolved.contains_key(&definition(2, 10)));

        for inactive in [
            overrides(&[("absent", "1.0.0", "src/lib.rs:1:1", "# Panics")]),
            overrides(&[("sample", "3.0.0", "src/lib.rs:1:1", "# Panics")]),
        ] {
            assert!(
                resolve(&inactive, &artifacts)
                    .expect("overrides for absent crate versions stay inactive")
                    .is_empty()
            );
        }
    }

    #[test]
    fn equivalent_source_mirrors_receive_the_same_override() {
        let first = facts(
            1,
            "src/lib.rs",
            "same-hash",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let second = facts(
            2,
            "src/lib.rs",
            "same-hash",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let configured = overrides(&[("sample", "1.0.0", "src/lib.rs:12:12", "# Safety")]);
        let artifacts = [
            ContractSourceArtifact::new(1, "sample", Some("1.0.0"), &first),
            ContractSourceArtifact::new(2, "sample", Some("1.0.0"), &second),
        ];

        let resolved =
            resolve(&configured, &artifacts).expect("byte-identical mirrors should be equivalent");

        assert_eq!(resolved.len(), 2);
        assert!(resolved.contains_key(&definition(1, 10)));
        assert!(resolved.contains_key(&definition(2, 10)));
    }

    #[test]
    fn artifacts_without_the_selected_path_or_definition_are_inactive() {
        let selected = facts(
            1,
            "src/lib.rs",
            "same-hash",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let configured = overrides(&[("sample", "1.0.0", "src/lib.rs:12:12", "# Safety")]);

        for mirror in [
            facts(
                2,
                "src/other.rs",
                "same-hash",
                &[("sample::selected", 10, 12, 100, 140)],
            ),
            facts(
                2,
                "src/lib.rs",
                "same-hash",
                &[("sample::selected", 10, 20, 100, 140)],
            ),
        ] {
            let artifacts = [
                ContractSourceArtifact::new(1, "sample", Some("1.0.0"), &selected),
                ContractSourceArtifact::new(2, "sample", Some("1.0.0"), &mirror),
            ];

            let resolved = resolve(&configured, &artifacts)
                .expect("crate targets and cfg variants without this definition are unrelated");

            assert_eq!(resolved.len(), 1);
            assert!(resolved.contains_key(&definition(1, 10)));
        }
    }

    #[test]
    fn source_override_rejects_different_contents_for_one_logical_source() {
        let first = facts(
            1,
            "src/lib.rs",
            "hash-a",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let second = facts(
            2,
            "src/lib.rs",
            "hash-b",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let configured = overrides(&[("sample", "1.0.0", "src/lib.rs:12:12", "# Panics")]);
        let artifacts = [
            ContractSourceArtifact::new(1, "sample", Some("1.0.0"), &first),
            ContractSourceArtifact::new(2, "sample", Some("1.0.0"), &second),
        ];

        let error = resolve(&configured, &artifacts)
            .expect_err("different source contents must fail closed");

        assert!(error.to_string().contains("different source contents"));
    }

    #[test]
    fn source_override_rejects_zero_or_multiple_definition_matches() {
        let source = facts(
            1,
            "src/lib.rs",
            "hash-a",
            &[
                ("sample::first", 10, 12, 100, 140),
                ("sample::second", 11, 13, 150, 190),
            ],
        );
        let artifacts = [ContractSourceArtifact::new(
            1,
            "sample",
            Some("1.0.0"),
            &source,
        )];

        let missing = overrides(&[("sample", "1.0.0", "src/lib.rs:20:21", "# Panics")]);
        let missing_error =
            resolve(&missing, &artifacts).expect_err("stale line selection must fail closed");
        assert!(missing_error.to_string().contains("matched no definition"));

        let ambiguous = overrides(&[("sample", "1.0.0", "src/lib.rs:12:13", "# Panics")]);
        let ambiguous_error = resolve(&ambiguous, &artifacts)
            .expect_err("two definitions in one line window must fail closed");
        assert!(ambiguous_error.to_string().contains("multiple definitions"));
        assert!(ambiguous_error.to_string().contains("sample::first"));
        assert!(ambiguous_error.to_string().contains("sample::second"));

        let mut shared_source = source.clone();
        let mut second = shared_source.definitions[0].clone();
        second.definition = shared_source.definitions[1].definition;
        shared_source.definitions[1] = second;
        let shared_artifact =
            ContractSourceArtifact::new(1, "sample", Some("1.0.0"), &shared_source);
        let shared_error = resolve(&ambiguous, &[shared_artifact])
            .expect_err("distinct definitions sharing a source location are still ambiguous");
        assert!(shared_error.to_string().contains("multiple definitions"));
    }

    #[test]
    fn source_override_handles_inactive_paths_and_rejects_unknown_versions_and_overlaps() {
        let source = facts(
            1,
            "src/lib.rs",
            "hash-a",
            &[("sample::selected", 10, 12, 100, 140)],
        );
        let versionless = [ContractSourceArtifact::new(1, "sample", None, &source)];
        let one = overrides(&[("sample", "1.0.0", "src/lib.rs:12:12", "# Panics")]);
        let version_error = resolve(&one, &versionless)
            .expect_err("an unknown matching crate version must fail closed");
        assert!(
            version_error
                .to_string()
                .contains("package version is unavailable")
        );

        let artifacts = [ContractSourceArtifact::new(
            1,
            "sample",
            Some("1.0.0"),
            &source,
        )];
        let missing_path = overrides(&[("sample", "1.0.0", "src/other.rs:1:2", "# Panics")]);
        assert!(
            resolve(&missing_path, &artifacts)
                .expect("a source path absent from this artifact is inactive")
                .is_empty()
        );

        let overlap = overrides(&[
            ("sample", "1.0.0", "src/lib.rs:10:12", "# Panics"),
            ("sample", "1.0.0", "src/lib.rs:12:15", "# Safety"),
        ]);
        let overlap_error = resolve(&overlap, &artifacts)
            .expect_err("two source selectors cannot target one definition");
        assert!(
            overlap_error
                .to_string()
                .contains("overlapping source overrides")
        );
    }
}
