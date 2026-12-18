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

pub const CACHE_FORMAT_VERSION: u32 = 53;
pub const CACHE_DIR_NAME: &str = "sniff-test-cache";
pub const CACHE_VERSION_DIR: &str = "v53";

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
    /// Builds a cache value from dependencies and facts already in serialized order.
    #[must_use]
    pub fn new(
        tool_version: impl Into<String>,
        rustc_version: impl Into<String>,
        artifact: ArtifactInfo,
        dependencies: Vec<RustcArtifactId>,
        facts: ArtifactFacts,
    ) -> Self {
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
