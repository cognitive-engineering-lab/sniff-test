//! Loading of direct, versioned artifact-fact caches.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;

use crate::artifact::{SourceFileFact, SourceFileId};
use crate::artifact_cache::{
    ArtifactAnalysisCache, ArtifactInfo, CacheError, CacheExpectations, RustcArtifactId,
    artifact_cache_path,
};

#[derive(Debug, Clone, Copy)]
struct SourceLocation {
    artifact: usize,
    source: usize,
}

/// All artifacts reachable from the active rustc externs.
#[derive(Debug, Default)]
pub struct ArtifactAnalysisGraph {
    artifacts: Vec<ArtifactAnalysisCache>,
    stable_crate_indices: HashMap<u64, usize>,
    direct: BTreeSet<RustcArtifactId>,
    sources: HashMap<SourceFileId, SourceLocation>,
}

impl ArtifactAnalysisGraph {
    /// Loads the facts of every extern and, transitively, of their
    /// dependencies, stopping at the first artifact that cannot be read.
    ///
    /// # Errors
    ///
    /// Returns a message naming the first missing or unreadable artifact.
    pub fn load(
        cache_dir: &Path,
        externs: &[RustcArtifactId],
        expected: &CacheExpectations<'_>,
    ) -> Result<Self, String> {
        Self::load_with(cache_dir, externs, |path| {
            ArtifactAnalysisCache::read(path, expected)
        })
    }

    fn load_with(
        cache_dir: &Path,
        externs: &[RustcArtifactId],
        mut read: impl FnMut(&Path) -> Result<ArtifactAnalysisCache, CacheError>,
    ) -> Result<Self, String> {
        let direct = externs.iter().cloned().collect::<BTreeSet<_>>();
        let mut pending = direct.iter().cloned().collect::<VecDeque<_>>();
        let mut loaded = BTreeMap::new();
        while let Some(artifact_id) = pending.pop_front() {
            if loaded.contains_key(&artifact_id) {
                continue;
            }
            let path = artifact_cache_path(cache_dir, &artifact_id);
            let analysis = read(&path).map_err(|error| {
                if error.is_missing_file() {
                    format!(
                        "missing artifact facts for {artifact_id} at {}",
                        path.display()
                    )
                } else {
                    format!("invalid artifact facts for {artifact_id}: {error}")
                }
            })?;
            pending.extend(analysis.dependencies.iter().cloned());
            loaded.insert(artifact_id, analysis);
        }

        let artifacts = loaded.into_values().collect::<Vec<_>>();
        let mut stable_crate_indices = HashMap::new();
        let mut sources = HashMap::new();
        for (artifact, analysis) in artifacts.iter().enumerate() {
            stable_crate_indices.insert(analysis.artifact.id.stable_crate_id, artifact);
            for (source, file) in analysis.facts.source_files.iter().enumerate() {
                sources
                    .entry(file.id)
                    .or_insert(SourceLocation { artifact, source });
            }
        }
        Ok(Self {
            artifacts,
            stable_crate_indices,
            direct,
            sources,
        })
    }

    pub fn artifacts(&self) -> impl Iterator<Item = &ArtifactAnalysisCache> {
        self.artifacts.iter()
    }

    /// Returns the persisted ownership metadata for the one exact artifact
    /// loaded under this stable crate identity.
    #[must_use]
    pub fn artifact_info_by_stable_crate_id(&self, stable_crate_id: u64) -> Option<&ArtifactInfo> {
        self.stable_crate_indices
            .get(&stable_crate_id)
            .map(|index| &self.artifacts[*index].artifact)
    }

    #[must_use]
    pub fn source_file(
        &self,
        source_file: SourceFileId,
    ) -> Option<(&ArtifactInfo, &SourceFileFact)> {
        let location = self.sources.get(&source_file)?;
        let artifact = &self.artifacts[location.artifact];
        Some((
            &artifact.artifact,
            &artifact.facts.source_files[location.source],
        ))
    }

    /// Direct rustc artifact identities, all of which were loaded.
    pub fn direct_dependency_ids(&self) -> impl Iterator<Item = RustcArtifactId> + '_ {
        self.direct.iter().cloned()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use internment::Intern;
    use tempfile::tempdir;

    use super::{ArtifactAnalysisGraph, artifact_cache_path};
    use crate::artifact::{
        ArtifactFacts, FunctionAttributesFact, FunctionFact, FunctionFactProvenance, FunctionId,
        SourceFileFact, SourceFileId,
    };
    use crate::artifact_cache::{
        ArtifactAnalysisCache, ArtifactInfo, ArtifactScope, CacheExpectations, RustcArtifactId,
    };
    use crate::namespace::StableDefPathHash;

    const EXPECTED: CacheExpectations<'static> = CacheExpectations {
        tool_version: "test-tool",
        rustc_version: "test-rustc",
    };

    #[test]
    fn recursively_loads_exact_rustc_artifacts_and_exposes_sources() {
        let directory = tempdir().expect("cache directory");
        let old_child_id = rustc_id(2, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let old_child = analysis_with_id("child-old", old_child_id.clone(), Vec::new(), Vec::new());
        let child = analysis("child-a", 2, Vec::new(), vec![generic_function(2, 20)]);
        let root = analysis(
            "root-a",
            1,
            vec![child.artifact.id.clone()],
            vec![generic_function(1, 10)],
        );
        let root_id = root.artifact.id.clone();
        let child_id = child.artifact.id.clone();
        write(directory.path(), &old_child);
        write(directory.path(), &child);
        write(directory.path(), &root);

        let graph = ArtifactAnalysisGraph::load(directory.path(), &[external(1)], &EXPECTED)
            .expect("every artifact loads");

        assert_eq!(
            graph
                .artifacts()
                .map(|artifact| artifact.artifact.id.clone())
                .collect::<Vec<_>>(),
            [root_id.clone(), child_id]
        );
        assert_eq!(
            graph
                .artifacts()
                .flat_map(|analysis| {
                    analysis.facts.source_files.iter().map(move |source| {
                        (
                            analysis.artifact.crate_name.as_str(),
                            source.filename.as_str(),
                        )
                    })
                })
                .collect::<Vec<_>>(),
            [("root-a", "src/root-a.rs"), ("child-a", "src/child-a.rs")]
        );
        assert_eq!(graph.direct_dependency_ids().collect::<Vec<_>>(), [root_id]);
    }

    #[test]
    fn stable_crate_lookup_preserves_workspace_and_dependency_scope() {
        let directory = tempdir().expect("cache directory");
        let dependency = analysis("third-party", 3, Vec::new(), vec![generic_function(3, 30)]);
        let workspace = analysis_with_scope(
            "workspace-sibling",
            2,
            ArtifactScope::Workspace,
            vec![dependency.artifact.id.clone()],
            vec![generic_function(2, 20)],
        );
        let root = analysis(
            "root",
            1,
            vec![workspace.artifact.id.clone()],
            vec![generic_function(1, 10)],
        );
        write(directory.path(), &dependency);
        write(directory.path(), &workspace);
        write(directory.path(), &root);

        let graph = ArtifactAnalysisGraph::load(directory.path(), &[external(1)], &EXPECTED)
            .expect("every artifact loads");

        let workspace_owner = graph
            .artifact_info_by_stable_crate_id(2)
            .expect("workspace sibling artifact info");
        assert_eq!(workspace_owner.crate_name, "workspace-sibling");
        assert_eq!(workspace_owner.scope, ArtifactScope::Workspace);
        let dependency_owner = graph
            .artifact_info_by_stable_crate_id(3)
            .expect("dependency artifact info");
        assert_eq!(dependency_owner.crate_name, "third-party");
        assert_eq!(dependency_owner.scope, ArtifactScope::Dependency);
        assert!(graph.artifact_info_by_stable_crate_id(99).is_none());
    }

    #[test]
    fn repeated_externs_share_one_rustc_artifact_identity() {
        let directory = tempdir().expect("cache directory");
        let artifact = analysis("shared-a", 1, Vec::new(), Vec::new());
        let artifact_id = artifact.artifact.id.clone();
        write(directory.path(), &artifact);

        let graph =
            ArtifactAnalysisGraph::load(directory.path(), &[external(1), external(1)], &EXPECTED)
                .expect("the shared artifact loads");

        assert_eq!(
            graph.direct_dependency_ids().collect::<Vec<_>>(),
            [artifact_id]
        );
    }

    #[test]
    fn distinguishes_missing_and_invalid_direct_inputs() {
        let directory = tempdir().expect("cache directory");
        let corrupt_id = rustc_id(1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let missing_id = rustc_id(2, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let corrupt = artifact_cache_path(directory.path(), &corrupt_id);
        fs::create_dir_all(corrupt.parent().expect("cache parent")).expect("create cache parent");
        fs::write(&corrupt, "{not json").expect("write corrupt cache");

        let missing = ArtifactAnalysisGraph::load(directory.path(), &[missing_id], &EXPECTED)
            .expect_err("a missing cache stops loading");
        assert!(
            missing.starts_with("missing artifact facts for"),
            "{missing}"
        );
        let invalid = ArtifactAnalysisGraph::load(directory.path(), &[corrupt_id], &EXPECTED)
            .expect_err("a corrupt cache stops loading");
        assert!(
            invalid.starts_with("invalid artifact facts for"),
            "{invalid}"
        );
    }

    #[test]
    fn extraction_environment_mismatches_are_reported_as_invalid() {
        let directory = tempdir().expect("cache directory");
        let artifact = analysis("root-a", 1, Vec::new(), Vec::new());
        write(directory.path(), &artifact);
        let stale_environment = CacheExpectations {
            rustc_version: "different-rustc",
            ..EXPECTED
        };

        let error =
            ArtifactAnalysisGraph::load(directory.path(), &[external(1)], &stale_environment)
                .expect_err("a cache from another rustc stops loading");

        assert!(error.contains("written by rustc test-rustc"), "{error}");
    }

    fn analysis(
        crate_name: &str,
        stable_crate_id: u64,
        dependencies: Vec<RustcArtifactId>,
        functions: Vec<FunctionFact>,
    ) -> ArtifactAnalysisCache {
        analysis_with_scope(
            crate_name,
            stable_crate_id,
            ArtifactScope::Dependency,
            dependencies,
            functions,
        )
    }

    fn analysis_with_scope(
        crate_name: &str,
        stable_crate_id: u64,
        scope: ArtifactScope,
        dependencies: Vec<RustcArtifactId>,
        functions: Vec<FunctionFact>,
    ) -> ArtifactAnalysisCache {
        analysis_with_id_and_scope(
            crate_name,
            rustc_id(stable_crate_id, &crate_hash(stable_crate_id)),
            scope,
            dependencies,
            functions,
        )
    }

    fn analysis_with_id(
        crate_name: &str,
        artifact_id: RustcArtifactId,
        dependencies: Vec<RustcArtifactId>,
        functions: Vec<FunctionFact>,
    ) -> ArtifactAnalysisCache {
        analysis_with_id_and_scope(
            crate_name,
            artifact_id,
            ArtifactScope::Dependency,
            dependencies,
            functions,
        )
    }

    fn analysis_with_id_and_scope(
        crate_name: &str,
        artifact_id: RustcArtifactId,
        scope: ArtifactScope,
        dependencies: Vec<RustcArtifactId>,
        functions: Vec<FunctionFact>,
    ) -> ArtifactAnalysisCache {
        let source_files = vec![SourceFileFact {
            logical_path: None,
            id: SourceFileId::new(format!("source-{crate_name}")),
            filename: format!("src/{crate_name}.rs"),
            content_hash: String::from("hash"),
            byte_len: 1,
        }];
        ArtifactAnalysisCache::new(
            EXPECTED.tool_version,
            EXPECTED.rustc_version,
            ArtifactInfo {
                package_version: None,
                id: artifact_id,
                crate_name: crate_name.to_owned(),
                scope,
            },
            dependencies,
            ArtifactFacts::new(functions, source_files),
        )
    }

    fn generic_function(stable_crate_id: u64, local_id: u64) -> FunctionFact {
        function(
            FunctionId::generic(definition_hash(stable_crate_id, local_id)),
            format!("crate{stable_crate_id}::generic_{local_id}"),
        )
    }

    fn function(function: FunctionId, display_path: String) -> FunctionFact {
        FunctionFact {
            function,
            provenance: FunctionFactProvenance::DefiningArtifact,
            is_fn_ptr_shim: false,
            display_path: Intern::from_ref(&display_path),
            attributes: FunctionAttributesFact {
                is_unsafe: false,
                is_exported: false,
                has_rust_body: true,
                is_foreign: false,
                namespace_candidates: vec![display_path],
            },
            contract_declaration: None,
            source_range: None,
            calls: Vec::new(),
            effects: Vec::new(),
            markers: Vec::new(),
            unverified_marker_probes: Vec::new(),
        }
    }

    fn definition_hash(stable_crate_id: u64, local_id: u64) -> StableDefPathHash {
        serde_json::from_str(&format!("\"{stable_crate_id:016x}{local_id:016x}\""))
            .expect("valid definition hash")
    }

    fn external(stable_crate_id: u64) -> RustcArtifactId {
        rustc_id(stable_crate_id, &crate_hash(stable_crate_id))
    }

    fn rustc_id(stable_crate_id: u64, svh: &str) -> RustcArtifactId {
        RustcArtifactId::new(stable_crate_id, svh)
    }

    fn crate_hash(stable_crate_id: u64) -> String {
        format!("{stable_crate_id:032x}")
    }

    fn write(directory: &Path, analysis: &ArtifactAnalysisCache) {
        analysis.write(directory).expect("write cache");
    }
}
