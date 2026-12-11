//! Loading and validation of direct, versioned artifact-fact caches.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::{self, Display, Formatter};
use std::path::{Path, PathBuf};

use crate::artifact::{SourceFileFact, SourceFileId};
use crate::artifact_cache::{
    ArtifactAnalysisCache, ArtifactInfo, CacheError, CacheExpectations, RustcArtifactId,
    artifact_cache_path,
};

/// A structured reason why an artifact could not join the composed graph.
#[derive(Debug)]
pub enum GraphLoadFailure {
    Missing {
        artifact_id: RustcArtifactId,
        path: PathBuf,
    },
    Invalid {
        artifact_id: RustcArtifactId,
        error: CacheError,
    },
    StableCrateIdConflict {
        stable_crate_id: u64,
        artifacts: Vec<RustcArtifactId>,
    },
}

impl Display for GraphLoadFailure {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { artifact_id, path } => write!(
                formatter,
                "missing artifact facts for {} at {}",
                artifact_id,
                path.display()
            ),
            Self::Invalid { artifact_id, error } => {
                write!(
                    formatter,
                    "invalid artifact facts for {artifact_id}: {error}"
                )
            }
            Self::StableCrateIdConflict {
                stable_crate_id,
                artifacts,
            } => write!(
                formatter,
                "rustc crate graph contains multiple SVHs for stable crate id \
                 {stable_crate_id:016x}: {}",
                artifacts
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

impl std::error::Error for GraphLoadFailure {}

#[derive(Debug, Clone, Copy)]
struct SourceLocation {
    artifact: usize,
    source: usize,
}

/// All verified artifacts reachable from the active rustc externs.
#[derive(Debug, Default)]
pub struct ArtifactAnalysisGraph {
    artifacts: Vec<ArtifactAnalysisCache>,
    artifact_indices: BTreeMap<RustcArtifactId, usize>,
    stable_crate_indices: HashMap<u64, usize>,
    direct: BTreeSet<RustcArtifactId>,
    sources: HashMap<SourceFileId, SourceLocation>,
    failures: Vec<GraphLoadFailure>,
}

impl ArtifactAnalysisGraph {
    #[must_use]
    pub fn load(
        cache_dir: &Path,
        externs: &[RustcArtifactId],
        expected: &CacheExpectations<'_>,
    ) -> Self {
        Self::load_with(cache_dir, externs, |_, path| {
            ArtifactAnalysisCache::read(path, expected)
        })
    }

    fn load_with(
        cache_dir: &Path,
        externs: &[RustcArtifactId],
        read: impl FnMut(&RustcArtifactId, &Path) -> Result<ArtifactAnalysisCache, CacheError>,
    ) -> Self {
        GraphLoader::new(cache_dir, externs, read).load()
    }

    fn from_loaded(
        loaded: BTreeMap<RustcArtifactId, ArtifactAnalysisCache>,
        direct: BTreeSet<RustcArtifactId>,
        failures: Vec<GraphLoadFailure>,
    ) -> Self {
        let artifacts = loaded.into_values().collect::<Vec<_>>();
        let mut artifact_indices = BTreeMap::new();
        let mut stable_crate_indices = HashMap::new();
        let mut sources = HashMap::new();
        for (artifact, analysis) in artifacts.iter().enumerate() {
            artifact_indices.insert(analysis.artifact.id.clone(), artifact);
            stable_crate_indices.insert(analysis.artifact.id.stable_crate_id, artifact);
            for (source, file) in analysis.facts.source_files.iter().enumerate() {
                sources
                    .entry(file.id.clone())
                    .or_insert(SourceLocation { artifact, source });
            }
        }
        Self {
            artifacts,
            artifact_indices,
            stable_crate_indices,
            direct,
            sources,
            failures,
        }
    }

    pub fn artifacts(&self) -> impl Iterator<Item = &ArtifactAnalysisCache> {
        self.artifacts.iter()
    }

    #[must_use]
    pub fn artifact(&self, artifact_id: &RustcArtifactId) -> Option<&ArtifactAnalysisCache> {
        self.artifact_indices
            .get(artifact_id)
            .map(|index| &self.artifacts[*index])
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
        source_file: &SourceFileId,
    ) -> Option<(&ArtifactInfo, &SourceFileFact)> {
        let location = self.sources.get(source_file)?;
        let artifact = &self.artifacts[location.artifact];
        Some((
            &artifact.artifact,
            &artifact.facts.source_files[location.source],
        ))
    }

    /// Direct rustc artifact identities that were read and verified.
    pub fn direct_dependency_ids(&self) -> impl Iterator<Item = RustcArtifactId> + '_ {
        self.direct
            .iter()
            .filter(|artifact_id| self.artifact_indices.contains_key(artifact_id))
            .cloned()
    }

    pub fn failures(&self) -> impl Iterator<Item = &GraphLoadFailure> {
        self.failures.iter()
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.failures.is_empty()
    }
}

struct GraphLoader<'a, R> {
    cache_dir: &'a Path,
    read: R,
    direct: BTreeSet<RustcArtifactId>,
    pending: VecDeque<RustcArtifactId>,
    attempted: BTreeSet<RustcArtifactId>,
    loaded: BTreeMap<RustcArtifactId, ArtifactAnalysisCache>,
    failures: Vec<GraphLoadFailure>,
}

impl<'a, R> GraphLoader<'a, R>
where
    R: FnMut(&RustcArtifactId, &Path) -> Result<ArtifactAnalysisCache, CacheError>,
{
    fn new(cache_dir: &'a Path, externs: &[RustcArtifactId], read: R) -> Self {
        let direct = externs.iter().cloned().collect::<BTreeSet<_>>();
        let pending = direct.iter().cloned().collect();
        Self {
            cache_dir,
            read,
            direct,
            pending,
            attempted: BTreeSet::new(),
            loaded: BTreeMap::new(),
            failures: Vec::new(),
        }
    }

    fn load(mut self) -> ArtifactAnalysisGraph {
        while let Some(artifact_id) = self.pending.pop_front() {
            self.load_artifact(&artifact_id);
        }
        self.reject_stable_crate_id_conflicts();
        ArtifactAnalysisGraph::from_loaded(self.loaded, self.direct, self.failures)
    }

    fn load_artifact(&mut self, artifact_id: &RustcArtifactId) {
        if !self.attempted.insert(artifact_id.clone()) {
            return;
        }
        let Some(analysis) = self.read_artifact(artifact_id) else {
            return;
        };

        for dependency in &analysis.dependencies {
            self.pending.push_back(dependency.clone());
        }
        self.loaded.insert(artifact_id.clone(), analysis);
    }

    fn read_artifact(&mut self, artifact_id: &RustcArtifactId) -> Option<ArtifactAnalysisCache> {
        let path = artifact_cache_path(self.cache_dir, artifact_id);
        match (self.read)(artifact_id, &path) {
            Ok(analysis) => Some(analysis),
            Err(error) if error.is_missing_file() => {
                self.failures.push(GraphLoadFailure::Missing {
                    artifact_id: artifact_id.clone(),
                    path,
                });
                None
            }
            Err(error) => {
                self.failures.push(GraphLoadFailure::Invalid {
                    artifact_id: artifact_id.clone(),
                    error,
                });
                None
            }
        }
    }

    fn reject_stable_crate_id_conflicts(&mut self) {
        let mut artifacts_by_stable_id = BTreeMap::<u64, Vec<RustcArtifactId>>::new();
        for artifact_id in self.loaded.keys() {
            artifacts_by_stable_id
                .entry(artifact_id.stable_crate_id)
                .or_default()
                .push(artifact_id.clone());
        }
        for (stable_crate_id, artifacts) in artifacts_by_stable_id {
            if artifacts.len() < 2 {
                continue;
            }
            self.failures.push(GraphLoadFailure::StableCrateIdConflict {
                stable_crate_id,
                artifacts: artifacts.clone(),
            });
            for artifact in artifacts {
                self.loaded.remove(&artifact);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::tempdir;

    use super::{
        ArtifactAnalysisGraph, GraphLoadFailure, artifact_cache_path,
    };
    use crate::artifact::{
        ArtifactFacts, FunctionAttributesFact, FunctionFact, FunctionFactProvenance, FunctionId,
        SourceFileFact, SourceFileId,
    };
    use crate::artifact_cache::{
        ArtifactAnalysisCache, ArtifactInfo, ArtifactScope, CacheError, CacheExpectations,
        RustcArtifactId,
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

        let graph =
            ArtifactAnalysisGraph::load(directory.path(), &[external(1)], &EXPECTED);

        assert!(graph.is_complete());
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
        assert!(graph.artifact(&old_child_id).is_none());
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

        let graph =
            ArtifactAnalysisGraph::load(directory.path(), &[external(1)], &EXPECTED);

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

        let graph = ArtifactAnalysisGraph::load(
            directory.path(),
            &[external(1), external(1)],
            &EXPECTED,
        );

        assert_eq!(graph.direct_dependency_ids().collect::<Vec<_>>(), [artifact_id]);
    }

    #[test]
    fn distinguishes_missing_and_invalid_direct_inputs() {
        let directory = tempdir().expect("cache directory");
        let corrupt_id = rustc_id(1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let missing_id = rustc_id(2, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let corrupt = artifact_cache_path(directory.path(), &corrupt_id);
        fs::create_dir_all(corrupt.parent().expect("cache parent")).expect("create cache parent");
        fs::write(&corrupt, "{not json").expect("write corrupt cache");

        let graph = ArtifactAnalysisGraph::load(
            directory.path(),
            &[
                corrupt_id.clone(),
                missing_id.clone(),
            ],
            &EXPECTED,
        );

        assert!(graph.failures().any(|failure| matches!(
            failure,
            GraphLoadFailure::Missing { artifact_id, .. } if artifact_id == &missing_id
        )));
        assert!(graph.failures().any(|failure| matches!(
            failure,
            GraphLoadFailure::Invalid { artifact_id, .. } if artifact_id == &corrupt_id
        )));
        assert_eq!(graph.direct_dependency_ids().count(), 0);
    }

    #[test]
    fn extraction_environment_mismatches_are_reported_as_invalid() {
        let directory = tempdir().expect("cache directory");
        let artifact = analysis("root-a", 1, Vec::new(), Vec::new());
        let artifact_id = artifact.artifact.id.clone();
        write(directory.path(), &artifact);
        let stale_environment = CacheExpectations {
            rustc_version: "different-rustc",
            ..EXPECTED
        };

        let graph = ArtifactAnalysisGraph::load(
            directory.path(),
            &[external(1)],
            &stale_environment,
        );

        assert!(matches!(
            graph.failures().next(),
            Some(GraphLoadFailure::Invalid {
                error: CacheError::Version { field: "rustc", .. },
                ..
            })
        ));
        assert!(graph.artifact(&artifact_id).is_none());
        assert_eq!(graph.direct_dependency_ids().count(), 0);
    }

    #[test]
    fn stable_crate_identity_conflicts_are_reported_and_excluded() {
        let directory = tempdir().expect("cache directory");
        let first_child_id = rustc_id(3, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let second_child_id = rustc_id(3, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let first_child = analysis_with_id(
            "child-first",
            first_child_id.clone(),
            Vec::new(),
            vec![generic_function(3, 30)],
        );
        let second_child = analysis_with_id(
            "child-second",
            second_child_id.clone(),
            Vec::new(),
            vec![generic_function(3, 30)],
        );
        let first = analysis("first-a", 1, vec![first_child_id.clone()], Vec::new());
        let second = analysis("second-a", 2, vec![second_child_id.clone()], Vec::new());
        write(directory.path(), &first_child);
        write(directory.path(), &second_child);
        write(directory.path(), &first);
        write(directory.path(), &second);

        let graph = ArtifactAnalysisGraph::load(
            directory.path(),
            &[external(1), external(2)],
            &EXPECTED,
        );

        assert!(matches!(
            graph.failures().next(),
            Some(GraphLoadFailure::StableCrateIdConflict {
                stable_crate_id: 3,
                artifacts,
            }) if artifacts == &[first_child_id.clone(), second_child_id.clone()]
        ));
        assert!(graph.artifact(&first_child_id).is_none());
        assert!(graph.artifact(&second_child_id).is_none());
        assert!(graph.artifact_info_by_stable_crate_id(3).is_none());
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
            display_path: display_path.clone(),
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
