//! Versioned on-disk envelope for policy-neutral artifact facts.
//!
//! The cache contains extraction facts only. Lint levels, selected report
//! roots, interpreted findings, and rendered traces deliberately live outside
//! this schema so a workspace can reinterpret one dependency artifact under a
//! different policy without recompiling it.

use std::cell::Cell;
use std::fmt::{self, Display, Formatter};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer as _, Serialize};

use crate::artifact::ArtifactFacts;

pub const CACHE_FORMAT_VERSION: u32 = 48;
pub const CACHE_DIR_NAME: &str = "sniff-test-cache";
pub const CACHE_VERSION_DIR: &str = "v48";

/// Cached policy-neutral analysis for one exact rustc output artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ArtifactAnalysisCache {
    pub format_version: u32,
    pub tool_version: String,
    pub rustc_version: String,
    pub artifact: ArtifactInfo,
    pub dependencies: Vec<RustcArtifactId>,
    pub facts: ArtifactFacts,
}

fn cache_format_version(source: &str) -> Result<u32, serde_json::Error> {
    struct HeaderVisitor<'version>(&'version Cell<Option<u32>>);

    impl<'de> Visitor<'de> for HeaderVisitor<'_> {
        type Value = ();

        fn expecting(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
            formatter.write_str("an artifact cache object with a format-version field")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            while let Some(field) = map.next_key::<String>()? {
                if field == "format-version" {
                    self.0.set(Some(map.next_value()?));
                    return Ok(());
                }
                map.next_value::<IgnoredAny>()?;
            }
            Err(serde::de::Error::missing_field("format-version"))
        }
    }

    let version = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_str(source);
    let parsed = deserializer.deserialize_map(HeaderVisitor(&version));
    // serde_json reports the unconsumed map tail after the visitor returns.
    // Once the version value itself parsed successfully, that is the intended
    // short-circuit; the full cache parser below reads current-version data.
    match version.get() {
        Some(version) => Ok(version),
        None => parsed.and_then(|()| Err(serde::de::Error::missing_field("format-version"))),
    }
}

impl ArtifactAnalysisCache {
    /// Builds a cache value in deterministic serialized order.
    #[must_use]
    pub fn new(
        tool_version: impl Into<String>,
        rustc_version: impl Into<String>,
        artifact: ArtifactInfo,
        mut dependencies: Vec<RustcArtifactId>,
        mut facts: ArtifactFacts,
    ) -> Self {
        dependencies.sort_unstable();
        dependencies.dedup();
        facts.canonicalize();
        Self {
            format_version: CACHE_FORMAT_VERSION,
            tool_version: tool_version.into(),
            rustc_version: rustc_version.into(),
            artifact,
            dependencies,
            facts,
        }
    }

    /// Writes this analysis to the path derived from its artifact identity.
    pub fn write(&self, cache_dir: &Path) -> Result<(), CacheError> {
        let path = artifact_cache_path(cache_dir, &self.artifact.id);
        let source = serde_json::to_string(self).map_err(|source| CacheError::Json {
            path: path.clone(),
            source,
        })?;
        write_atomic(&path, &source)
    }

    /// Reads one current-format cache file against the active extraction
    /// environment.
    pub fn read(path: &Path, expected: &CacheExpectations<'_>) -> Result<Self, CacheError> {
        let source = std::fs::read_to_string(path).map_err(|source| CacheError::Io {
            path: path.to_owned(),
            source,
        })?;
        let version = cache_format_version(&source).map_err(|source| CacheError::Json {
            path: path.to_owned(),
            source,
        })?;
        if version != CACHE_FORMAT_VERSION {
            return Err(CacheError::Format {
                path: path.to_owned(),
                version,
            });
        }

        let analysis =
            serde_json::from_str::<Self>(&source).map_err(|source| CacheError::Json {
                path: path.to_owned(),
                source,
            })?;
        for (field, found, expected) in [
            (
                "sniff-test",
                analysis.tool_version.as_str(),
                expected.tool_version,
            ),
            (
                "rustc",
                analysis.rustc_version.as_str(),
                expected.rustc_version,
            ),
        ] {
            if found != expected {
                return Err(CacheError::Version {
                    path: path.to_owned(),
                    field,
                    found: found.to_owned(),
                    expected: expected.to_owned(),
                });
            }
        }
        Ok(analysis)
    }
}

/// rustc's identity for one loadable crate artifact.
///
/// The stable crate ID identifies the crate, while the strict version hash
/// (SVH) selects the exact artifact rustc loaded. Cargo output filenames are
/// deliberately not part of this identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RustcArtifactId {
    pub stable_crate_id: u64,
    pub svh: String,
}

impl RustcArtifactId {
    #[must_use]
    pub fn new(stable_crate_id: u64, svh: impl Into<String>) -> Self {
        Self {
            stable_crate_id,
            svh: svh.into(),
        }
    }
}

impl Display for RustcArtifactId {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:016x}-{}", self.stable_crate_id, self.svh)
    }
}

/// Identity and provenance for the exact compiled artifact represented here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ArtifactInfo {
    pub id: RustcArtifactId,
    pub crate_name: String,
    /// Exact Cargo package version when rustc was invoked by Cargo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
    pub scope: ArtifactScope,
}

/// Cargo ownership of the artifact at the time its facts were extracted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactScope {
    Workspace,
    Dependency,
}

#[derive(Debug, Clone, Copy)]
pub struct CacheExpectations<'a> {
    pub tool_version: &'a str,
    pub rustc_version: &'a str,
}

#[derive(Debug)]
pub enum CacheError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    Format {
        path: PathBuf,
        version: u32,
    },
    Version {
        path: PathBuf,
        field: &'static str,
        found: String,
        expected: String,
    },
}

impl CacheError {
    #[must_use]
    pub fn is_missing_file(&self) -> bool {
        matches!(
            self,
            Self::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound
        )
    }
}

impl Display for CacheError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(formatter, "failed to access {}: {source}", path.display())
            }
            Self::Json { path, source } => {
                write!(formatter, "failed to parse {}: {source}", path.display())
            }
            Self::Format { path, version } => write!(
                formatter,
                "unsupported cache format {version} in {}",
                path.display()
            ),
            Self::Version {
                path,
                field,
                found,
                expected,
            } => write!(
                formatter,
                "stale cache {}: written by {field} {found}, current is {expected}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for CacheError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::Format { .. } | Self::Version { .. } => None,
        }
    }
}

#[must_use]
pub fn artifact_cache_path(cache_dir: &Path, artifact_id: &RustcArtifactId) -> PathBuf {
    cache_dir
        .join("artifacts")
        .join(format!("{artifact_id}.json"))
}

#[must_use]
pub fn default_cache_dir(target_dir: impl AsRef<Path>) -> PathBuf {
    target_dir
        .as_ref()
        .join(CACHE_DIR_NAME)
        .join(CACHE_VERSION_DIR)
}

fn write_atomic(path: &Path, source: &str) -> Result<(), CacheError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| CacheError::Io {
        path: parent.to_owned(),
        source,
    })?;
    let mut temporary_file =
        tempfile::NamedTempFile::new_in(parent).map_err(|source| CacheError::Io {
            path: parent.to_owned(),
            source,
        })?;
    temporary_file
        .write_all(source.as_bytes())
        .map_err(|source| CacheError::Io {
            path: temporary_file.path().to_owned(),
            source,
        })?;
    temporary_file
        .persist(path)
        .map(|_| ())
        .map_err(|error| CacheError::Io {
            path: path.to_owned(),
            source: error.error,
        })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::tempdir;

    use super::{
        ArtifactAnalysisCache, ArtifactInfo, ArtifactScope, CACHE_FORMAT_VERSION, CacheError,
        CacheExpectations, RustcArtifactId, artifact_cache_path, default_cache_dir,
    };
    use crate::artifact::{
        ArtifactFacts, DefinitionSourceFact, FunctionAttributesFact, FunctionFact,
        FunctionFactProvenance, FunctionId, SourceFileFact, SourceFileId, SourceRangeFact,
    };
    use crate::namespace::StableDefPathHash;

    const LOCAL_STABLE_CRATE_ID: u64 = 1;

    fn def_hash(value: &str) -> StableDefPathHash {
        serde_json::from_str(&format!("\"{value}\"")).expect("valid definition hash")
    }

    fn facts() -> ArtifactFacts {
        let source = SourceFileFact {
            id: SourceFileId::new("source-1"),
            filename: String::from("src/lib.rs"),
            logical_path: Some(String::from("src/lib.rs")),
            content_hash: String::from("sha256:0123456789abcdef"),
            byte_len: 100,
        };
        let definition = def_hash("00000000000000010000000000000002");
        ArtifactFacts::with_definitions(
            vec![FunctionFact {
                function: FunctionId::generic(definition),
                provenance: FunctionFactProvenance::DefiningArtifact,
                is_fn_ptr_shim: false,
                display_path: String::from("sample::root"),
                attributes: FunctionAttributesFact {
                    is_unsafe: false,
                    is_exported: true,
                    has_rust_body: true,
                    is_foreign: false,
                    namespace_candidates: vec![String::from("sample::root")],
                },
                contract_declaration: None,
                source_range: None,
                calls: Vec::new(),
                effects: Vec::new(),
                markers: Vec::new(),
                unverified_marker_probes: Vec::new(),
            }],
            vec![source],
            vec![DefinitionSourceFact {
                definition,
                display_path: String::from("sample::root"),
                source_range: SourceRangeFact {
                    file: SourceFileId::new("source-1"),
                    byte_start: 0,
                    byte_end: 20,
                },
                start_line: 1,
            }],
        )
    }

    fn artifact() -> ArtifactInfo {
        ArtifactInfo {
            id: rustc_id(LOCAL_STABLE_CRATE_ID, "0123456789abcdef0123456789abcdef"),
            crate_name: String::from("sample"),
            package_version: Some(String::from("1.2.3")),
            scope: ArtifactScope::Workspace,
        }
    }

    fn analysis() -> ArtifactAnalysisCache {
        ArtifactAnalysisCache::new(
            "0.1.0",
            "rustc 1.90.0-nightly",
            artifact(),
            vec![rustc_id(2, "22222222222222222222222222222222")],
            facts(),
        )
    }

    fn expectations() -> CacheExpectations<'static> {
        CacheExpectations {
            tool_version: "0.1.0",
            rustc_version: "rustc 1.90.0-nightly",
        }
    }

    fn rustc_id(stable_crate_id: u64, svh: &str) -> RustcArtifactId {
        RustcArtifactId::new(stable_crate_id, svh)
    }

    #[test]
    fn rustc_identity_alone_determines_the_cache_path() {
        let identity =
            RustcArtifactId::new(0x0123_4567_89ab_cdef, "fedcba98765432100123456789abcdef");

        assert_eq!(
            identity.to_string(),
            "0123456789abcdef-fedcba98765432100123456789abcdef"
        );
        assert_eq!(
            artifact_cache_path(Path::new("/cache"), &identity).to_string_lossy(),
            "/cache/artifacts/0123456789abcdef-fedcba98765432100123456789abcdef.json"
        );
    }

    #[test]
    fn current_format_round_trip_preserves_artifact_identity_scope_dependencies_and_facts() {
        let directory = tempdir().expect("temporary cache root");
        let expected = analysis();
        expected.write(directory.path()).expect("write cache");

        let path = artifact_cache_path(directory.path(), &expected.artifact.id);
        let source = fs::read_to_string(&path).expect("read serialized cache");
        let json: serde_json::Value = serde_json::from_str(&source).expect("valid JSON");
        let object = json.as_object().expect("cache object");

        assert_eq!(CACHE_FORMAT_VERSION, 48);
        assert_eq!(json["format-version"], CACHE_FORMAT_VERSION);
        let mut fields = object.keys().map(String::as_str).collect::<Vec<_>>();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "artifact",
                "dependencies",
                "facts",
                "format-version",
                "rustc-version",
                "tool-version",
            ]
        );
        assert_eq!(
            json["artifact"]["id"]["stable-crate-id"],
            LOCAL_STABLE_CRATE_ID
        );
        assert_eq!(
            json["artifact"]["id"]["svh"],
            "0123456789abcdef0123456789abcdef"
        );
        let artifact = json["artifact"].as_object().expect("artifact object");
        let mut artifact_fields = artifact.keys().map(String::as_str).collect::<Vec<_>>();
        artifact_fields.sort_unstable();
        assert_eq!(
            artifact_fields,
            ["crate-name", "id", "package-version", "scope"]
        );
        assert_eq!(json["artifact"]["package-version"], "1.2.3");
        assert_eq!(json["artifact"]["scope"], "workspace");
        assert_eq!(
            json["facts"]["source-files"][0]["logical-path"],
            "src/lib.rs"
        );
        assert_eq!(json["facts"]["definitions"][0]["start-line"], 1);

        let decoded = ArtifactAnalysisCache::read(&path, &expectations()).expect("read cache");
        assert_eq!(decoded, expected);
        assert_eq!(decoded.facts, facts());
        assert_eq!(
            decoded.dependencies,
            [rustc_id(2, "22222222222222222222222222222222")]
        );
    }

    #[test]
    fn current_format_round_trip_preserves_dependency_scope() {
        let directory = tempdir().expect("temporary cache root");
        let mut expected = analysis();
        expected.artifact.scope = ArtifactScope::Dependency;
        expected.write(directory.path()).expect("write cache");

        let path = artifact_cache_path(directory.path(), &expected.artifact.id);
        let decoded = ArtifactAnalysisCache::read(&path, &expectations()).expect("read cache");

        assert_eq!(decoded.artifact.scope, ArtifactScope::Dependency);
        assert_eq!(
            serde_json::to_value(decoded).expect("serialize cache")["artifact"]["scope"],
            "dependency"
        );
    }

    #[test]
    fn cache_writes_compact_json() {
        let directory = tempdir().expect("temporary cache root");
        let analysis = analysis();
        analysis.write(directory.path()).expect("write cache");

        let path = artifact_cache_path(directory.path(), &analysis.artifact.id);
        let source = fs::read_to_string(path).expect("read serialized cache");

        assert!(!source.contains('\n'));
    }

    #[test]
    fn writing_same_rustc_artifact_identity_refreshes_cached_facts() {
        let directory = tempdir().expect("temporary cache root");
        let first = analysis();
        let second = analysis();

        first.write(directory.path()).expect("write first cache");
        second.write(directory.path()).expect("refresh first cache");

        let path = artifact_cache_path(directory.path(), &second.artifact.id);
        let decoded =
            ArtifactAnalysisCache::read(&path, &expectations()).expect("read refreshed cache");

        assert_eq!(decoded, second);
    }

    #[test]
    fn canonicalization_makes_dependency_order_irrelevant() {
        let dependencies = vec![
            rustc_id(3, "33333333333333333333333333333333"),
            rustc_id(2, "22222222222222222222222222222222"),
        ];
        let forward =
            ArtifactAnalysisCache::new("0.1.0", "rustc", artifact(), dependencies.clone(), facts());
        let reverse = ArtifactAnalysisCache::new(
            "0.1.0",
            "rustc",
            artifact(),
            dependencies.into_iter().rev().collect(),
            facts(),
        );

        assert_eq!(forward, reverse);
        assert_eq!(forward.dependencies[0].stable_crate_id, 2);
    }

    #[test]
    fn exact_duplicate_dependencies_are_deduplicated() {
        let dependency = rustc_id(2, "22222222222222222222222222222222");
        let analysis = ArtifactAnalysisCache::new(
            "0.1.0",
            "rustc",
            artifact(),
            vec![dependency.clone(), dependency.clone()],
            facts(),
        );

        assert_eq!(analysis.dependencies, [dependency]);
    }

    #[test]
    fn rustc_artifact_identity_does_not_include_package_version() {
        let mut first = artifact();
        let mut second = artifact();
        first.package_version = Some(String::from("1.0.0"));
        second.package_version = Some(String::from("2.0.0"));

        assert_eq!(
            artifact_cache_path(Path::new("/cache"), &first.id),
            artifact_cache_path(Path::new("/cache"), &second.id)
        );
    }

    #[test]
    fn read_rejects_older_formats_before_deserializing() {
        let directory = tempdir().expect("temporary cache root");
        let version = CACHE_FORMAT_VERSION - 1;
        let path = directory.path().join(format!("v{version}.json"));
        fs::write(&path, format!(r#"{{"format-version":{version},"facts":"#))
            .expect("write incompatible cache header");

        let error = ArtifactAnalysisCache::read(&path, &expectations())
            .expect_err("older cache formats must be rejected");

        assert!(
            matches!(&error, CacheError::Format { version: actual, .. } if *actual == version),
            "unexpected error for cache format v{version}: {error}"
        );
    }

    #[test]
    fn cache_paths_use_the_current_version_directory() {
        let root = default_cache_dir("/target/plugin-nightly");
        let identity = rustc_id(1, "0123456789abcdef0123456789abcdef");

        assert_eq!(
            root.to_string_lossy(),
            "/target/plugin-nightly/sniff-test-cache/v48"
        );
        assert_eq!(
            artifact_cache_path(&root, &identity).to_string_lossy(),
            "/target/plugin-nightly/sniff-test-cache/v48/artifacts/0000000000000001-0123456789abcdef0123456789abcdef.json"
        );
    }
}
