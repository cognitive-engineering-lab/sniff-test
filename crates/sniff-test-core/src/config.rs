//! Configuration parsing and matching.
//!
//! The public config stores user-facing TOML values. Namespace and function
//! patterns are compiled during parsing so MIR traversal can query policy
//! without rebuilding matchers for every edge.
//!
//! Path patterns treat `::` as a separator. For example, `std` matches only
//! the crate namespace root, `std::*` matches one segment under `std`, and
//! `std::**` matches `std` and everything beneath it. Definitions are matched
//! against their stable namespace forms (crate root, definition-site path, and
//! impl self-type path) plus rustc's session-rendered display path; see
//! [`crate::namespace::namespace_candidates`]. Thus `alloc::**` also covers
//! trait-impl methods such as `<Vec<T> as Index<usize>>::index`. Use Rust crate
//! names in patterns, such as `proc_macro2`, not package names like
//! `proc-macro2`.

use std::collections::{BTreeMap, btree_map::Entry};
use std::fmt::{Debug, Display, Formatter};
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::contracts::{ContractDocOverrides, SourceContractSelector, SourceContractSelectorError};
use crate::path_patterns::PathPatterns;

pub const DEFAULT_MANIFEST_FILE: &str = "sniff-test.toml";
pub const EXAMPLE_MANIFEST: &str = include_str!("../example-manifest.toml");

const REGENERATE_MANIFEST_HELP: &str = "The configuration may be outdated. To regenerate it, run `cargo sniff-test init --force`. This may overwrite your existing configuration.";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SniffTestConfig {
    pub compiler: CompilerConfig,
    pub analysis: AnalysisConfig,
    pub contracts: ContractsConfig,
    pub effects: BTreeMap<String, EffectConfig>,
    pub warnings: Vec<ConfigWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigWarning {
    pub field: String,
    pub message: String,
    unknown_entry: bool,
}

#[derive(Deserialize, Default)]
struct RawSniffTestConfig {
    #[serde(default)]
    compiler: CompilerConfig,
    #[serde(default)]
    analysis: AnalysisConfig,
    #[serde(default)]
    contracts: ContractsConfig,
    #[serde(flatten)]
    effects: BTreeMap<String, toml::Value>,
}

impl<'de> Deserialize<'de> for SniffTestConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSniffTestConfig::deserialize(deserializer)?;
        Self::from_raw(raw, BTreeMap::new()).map_err(serde::de::Error::custom)
    }
}

impl SniffTestConfig {
    fn from_raw(
        raw: RawSniffTestConfig,
        effect_defaults: BTreeMap<String, EffectConfig>,
    ) -> Result<Self, String> {
        let mut config = Self {
            effects: effect_defaults,
            ..Self::default()
        };
        config.compiler = raw.compiler;
        config.analysis = raw.analysis;
        config.contracts = raw.contracts;
        if config
            .analysis
            .source_crates
            .as_ref()
            .is_some_and(Vec::is_empty)
        {
            config.warnings.push(ConfigWarning {
                field: String::from("analysis.source-crates"),
                message: String::from("no source crate is selected"),
                unknown_entry: false,
            });
        }
        for (name, effect) in raw.effects {
            let Some(default) = config.effects.get_mut(&name) else {
                return Err(format!("unknown effect section `{name}`"));
            };
            let effect: RawEffectConfig = effect
                .try_into()
                .map_err(|error| format!("in section `{name}`: {error}"))?;
            effect.apply(&name, default, &mut config.warnings);
        }
        Ok(config)
    }
    #[must_use]
    pub fn effect(&self, name: &str) -> &EffectConfig {
        self.effects
            .get(name)
            .unwrap_or_else(|| panic!("unregistered effect `{name}`"))
    }

    #[must_use]
    pub fn effect_mut(&mut self, name: &str) -> &mut EffectConfig {
        self.effects
            .get_mut(name)
            .unwrap_or_else(|| panic!("unregistered effect `{name}`"))
    }

    /// Loads a sniff-test manifest from disk.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or when the manifest contains unsupported
    /// syntax.
    pub fn from_manifest_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::from_manifest_path_with_effects(path, BTreeMap::new())
    }

    pub fn from_manifest_path_with_effects(
        path: impl AsRef<Path>,
        effect_defaults: BTreeMap<String, EffectConfig>,
    ) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let source = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        let mut config =
            Self::from_manifest_str_with_effects(&source, effect_defaults).map_err(|error| {
                ConfigError::Parse {
                    path: path.to_owned(),
                    input: source,
                    source: Box::new(error),
                }
            })?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        config.contracts.load_overrides(base_dir)?;
        Ok(config)
    }

    /// Parses a sniff-test manifest from a string.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest contains unsupported syntax.
    pub fn from_manifest_str(source: &str) -> Result<Self, toml::de::Error> {
        Self::from_manifest_str_with_effects(source, BTreeMap::new())
    }

    pub fn from_manifest_str_with_effects(
        source: &str,
        effect_defaults: BTreeMap<String, EffectConfig>,
    ) -> Result<Self, toml::de::Error> {
        let raw: RawSniffTestConfig = toml::from_str(source)?;
        Self::from_raw(raw, effect_defaults).map_err(serde::de::Error::custom)
    }

    pub fn emit_warnings(&self, path: &Path) {
        for warning in &self.warnings {
            eprintln!(
                "warning: {}: {}: {}",
                path.display(),
                warning.field,
                warning.message
            );
        }
        if self.warnings.iter().any(|warning| warning.unknown_entry) {
            eprintln!("help: {REGENERATE_MANIFEST_HELP}");
        }
    }
}

#[cfg(test)]
#[must_use]
pub fn test_config() -> SniffTestConfig {
    SniffTestConfig {
        effects: crate::effects::registered_effect_configs(),
        ..SniffTestConfig::default()
    }
}

#[cfg(test)]
pub fn test_from_manifest_str(source: &str) -> Result<SniffTestConfig, toml::de::Error> {
    SniffTestConfig::from_manifest_str_with_effects(
        source,
        crate::effects::registered_effect_configs(),
    )
}

#[cfg(test)]
pub fn test_from_manifest_path(path: impl AsRef<Path>) -> Result<SniffTestConfig, ConfigError> {
    SniffTestConfig::from_manifest_path_with_effects(
        path,
        crate::effects::registered_effect_configs(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[serde(default)]
pub struct CompilerConfig {
    /// Whether rustc should emit integer overflow and invalid-shift checks.
    pub overflow_checks: OverflowChecks,
    /// Whether rustc should perform MIR inlining before analysis.
    pub inline_mir: MirInlining,
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            overflow_checks: OverflowChecks::Profile,
            inline_mir: MirInlining::Off,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[serde(default)]
pub struct AnalysisConfig {
    /// Current-crate functions selected as report roots.
    pub report_roots: Spanned<ReportRootSet>,
    /// Crates whose effect sources may start report traces. `crate` means the
    /// current reporting crate; omission selects every crate.
    pub source_crates: Option<Vec<String>>,
    /// How `// PANIC:` and `// SAFETY:` comments are found for spans produced
    /// by macro expansion.
    pub marker_probing: MarkerProbing,
    /// How call-site comments are matched against documented effect
    /// obligations.
    pub effect_doc_matching: EffectDocMatching,
    /// User-facing severity for analyzer-wide finding classes.
    pub lints: AnalysisLintConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[serde(default)]
pub struct ContractsConfig {
    /// TOML files containing synthetic rustdoc markdown overrides.
    pub override_files: Vec<PathBuf>,
    #[serde(skip)]
    pub overrides: ContractDocOverrides,
    #[serde(skip)]
    resolved_override_files: Vec<PathBuf>,
}

impl ContractsConfig {
    #[must_use]
    pub fn resolved_override_files(&self) -> &[PathBuf] {
        &self.resolved_override_files
    }

    fn load_overrides(&mut self, base_dir: &Path) -> Result<(), ConfigError> {
        let mut entries = Vec::new();
        let mut source_entries = BTreeMap::new();
        let mut resolved_files = Vec::new();
        for path in &self.override_files {
            let path = if path.is_absolute() {
                path.clone()
            } else {
                base_dir.join(path)
            };
            let source =
                std::fs::read_to_string(&path).map_err(|source| ConfigError::OverrideIo {
                    path: path.clone(),
                    source,
                })?;
            let override_file =
                toml::from_str::<ContractDocOverrideFile>(&source).map_err(|error| {
                    ConfigError::OverrideParse {
                        path: path.clone(),
                        input: source,
                        source: Box::new(error),
                    }
                })?;
            let file_entries = override_file
                .overrides
                .namespaces
                .into_iter()
                .map(|(pattern, markdown)| (pattern, normalize_override_markdown(&markdown)))
                .collect::<Vec<_>>();
            ContractDocOverrides::new(file_entries.clone()).map_err(|source| {
                ConfigError::OverrideGlob {
                    path: path.clone(),
                    source,
                }
            })?;
            entries.extend(file_entries);
            for (crate_name, versions) in override_file.overrides.crates {
                SourceContractSelector::validate_crate_name(&crate_name).map_err(|source| {
                    ConfigError::OverrideSource {
                        path: path.clone(),
                        source: ContractSourceOverrideError::InvalidSelector(source),
                    }
                })?;
                for (version, locations) in versions {
                    SourceContractSelector::validate_version(&version).map_err(|source| {
                        ConfigError::OverrideSource {
                            path: path.clone(),
                            source: ContractSourceOverrideError::InvalidSelector(source),
                        }
                    })?;
                    for (location, markdown) in locations {
                        let selector = SourceContractSelector::parse(
                            crate_name.clone(),
                            version.clone(),
                            &location,
                        )
                        .map_err(|source| ConfigError::OverrideSource {
                            path: path.clone(),
                            source: ContractSourceOverrideError::InvalidSelector(source),
                        })?;
                        match source_entries.entry(selector) {
                            Entry::Vacant(entry) => {
                                entry.insert(normalize_override_markdown(&markdown));
                            }
                            Entry::Occupied(entry) => {
                                return Err(ConfigError::OverrideSource {
                                    path: path.clone(),
                                    source: ContractSourceOverrideError::DuplicateSelector(
                                        entry.key().clone(),
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            resolved_files.push(path);
        }

        self.overrides = ContractDocOverrides::with_source_entries(entries, source_entries)
            .expect("override globs were validated per file");
        self.resolved_override_files = resolved_files;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractDocOverrideFile {
    overrides: ContractDocOverrideEntries,
}

#[derive(Debug, Clone, Deserialize)]
struct ContractDocOverrideEntries {
    #[serde(default)]
    crates: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
    #[serde(flatten)]
    namespaces: BTreeMap<String, String>,
}

fn normalize_override_markdown(markdown: &str) -> String {
    let lines = markdown.lines().collect::<Vec<_>>();
    let first_nonblank = lines
        .iter()
        .position(|line| !line.trim().is_empty())
        .unwrap_or(0);
    let last_nonblank = lines
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .unwrap_or(first_nonblank);
    let lines = &lines[first_nonblank..=last_nonblank];
    let indent = lines
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);
    lines
        .iter()
        .map(|line| line.get(indent..).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            report_roots: Spanned::new(0..0, ReportRootSet::Public),
            source_crates: None,
            marker_probing: MarkerProbing::MacroDefinitionFirst,
            effect_doc_matching: EffectDocMatching::AnyJustification,
            lints: AnalysisLintConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectDocMatching {
    /// Any nonempty justification discharges the complete documented effect
    /// contract, regardless of its requirement names or list structure.
    #[default]
    AnyJustification,
    /// Each documented requirement must have a corresponding justification,
    /// matched by name or anonymous list structure.
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MarkerProbing {
    /// Probe the final user callsite only.
    SourceCallsite,
    /// Probe macro definition spans first, then macro callsites outward, then
    /// the final user callsite.
    #[default]
    MacroDefinitionFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
pub struct AnalysisLintConfig {
    pub undocumented_effect_invocation: LintLevel,
}

impl Default for AnalysisLintConfig {
    fn default() -> Self {
        Self {
            undocumented_effect_invocation: LintLevel::Warn,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum OverflowChecks {
    /// Respect the selected Cargo/rustc profile.
    #[default]
    Profile,
    /// Force `-C overflow-checks=yes`.
    On,
    /// Force `-C overflow-checks=no`.
    Off,
}

impl OverflowChecks {
    #[must_use]
    pub fn rustc_flag(self) -> Option<&'static str> {
        match self {
            Self::Profile => None,
            Self::On => Some("overflow-checks=yes"),
            Self::Off => Some("overflow-checks=no"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MirInlining {
    /// Respect rustc's selected behavior.
    Profile,
    /// Force `-Z inline-mir=yes`.
    On,
    /// Force `-Z inline-mir=no` and disable MIR inline passes.
    #[default]
    Off,
}

impl MirInlining {
    #[must_use]
    pub fn rustc_flags(self) -> &'static [&'static str] {
        match self {
            Self::Profile => &[],
            Self::On => &["inline-mir=yes"],
            Self::Off => &[
                "inline-mir=no",
                "inline-mir-threshold=0",
                "inline-mir-forwarder-threshold=0",
                "inline-mir-hint-threshold=0",
                "mir-enable-passes=-Inline,-ForceInline",
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectConfig {
    pub ignored_namespaces: PathPatterns,
    pub trusted_boundary_namespaces: PathPatterns,
    pub lints: EffectLintConfig,
    pub coverage: CoverageConfig,
}

impl EffectConfig {
    #[must_use]
    pub fn builder() -> EffectConfigBuilder {
        EffectConfigBuilder::default()
    }

    #[must_use]
    pub fn ignored_namespaces(&self) -> &PathPatterns {
        &self.ignored_namespaces
    }

    #[must_use]
    pub fn trusted_boundary_namespaces(&self) -> &PathPatterns {
        &self.trusted_boundary_namespaces
    }

    #[must_use]
    pub fn finding_lints(&self) -> EffectFindingLints {
        EffectFindingLints {
            concrete_invocation: self.lints.invocation,
            ambiguous_marker: self.lints.ambiguous_marker,
            ambiguous_requirement: self.lints.ambiguous_requirement,
        }
    }

    #[must_use]
    pub fn operation_lint(&self, operation: Option<&str>) -> LintLevel {
        operation
            .and_then(|kind| self.lints.operations.get(kind))
            .copied()
            .unwrap_or(self.lints.operation)
    }

    #[must_use]
    pub fn effective_coverage(&self) -> EffectiveCoverageConfig {
        EffectiveCoverageConfig {
            unresolved_call_target: self.coverage.unresolved_call_target,
            analysis_incomplete: self.coverage.analysis_incomplete,
        }
    }

    #[must_use]
    #[cfg(test)]
    pub fn ignores_candidates(&self, candidates: &[String]) -> bool {
        self.ignored_namespaces
            .best_candidates_match(candidates)
            .is_some()
    }
}

#[derive(Debug, Default)]
pub struct EffectConfigBuilder {
    config: EffectConfig,
}

impl EffectConfigBuilder {
    #[must_use]
    pub fn ignored_namespaces(mut self, paths: PathPatterns) -> Self {
        self.config.ignored_namespaces = paths;
        self
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn trusted_boundary_namespaces(mut self, paths: PathPatterns) -> Self {
        self.config.trusted_boundary_namespaces = paths;
        self
    }

    #[must_use]
    pub fn operation(mut self, name: impl Into<String>, level: LintLevel) -> Self {
        let name = name.into();
        assert!(
            self.config
                .lints
                .operations
                .insert(name.clone(), level)
                .is_none(),
            "duplicate effect operation `{name}`"
        );
        self
    }

    #[must_use]
    pub fn operations(
        mut self,
        level: LintLevel,
        names: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        for name in names {
            self = self.operation(name, level);
        }
        self
    }

    #[must_use]
    pub fn build(self) -> EffectConfig {
        self.config
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct EffectLintConfig {
    pub ambiguous_marker: LintLevel,
    pub ambiguous_requirement: LintLevel,
    pub invocation: LintLevel,
    pub operation: LintLevel,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub operations: BTreeMap<String, LintLevel>,
}

impl Default for EffectLintConfig {
    fn default() -> Self {
        Self {
            ambiguous_marker: LintLevel::Warn,
            ambiguous_requirement: LintLevel::Warn,
            invocation: LintLevel::Warn,
            operation: LintLevel::Warn,
            operations: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LintLevel {
    Allow,
    Warn,
    Deny,
}

impl LintLevel {
    #[must_use]
    pub fn is_allow(self) -> bool {
        self == Self::Allow
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
pub struct CoverageConfig {
    pub unresolved_call_target: LintLevel,
    pub analysis_incomplete: LintLevel,
}

impl Default for CoverageConfig {
    fn default() -> Self {
        Self {
            unresolved_call_target: LintLevel::Allow,
            analysis_incomplete: LintLevel::Allow,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveCoverageConfig {
    pub unresolved_call_target: LintLevel,
    pub analysis_incomplete: LintLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectFindingLints {
    pub concrete_invocation: LintLevel,
    pub ambiguous_marker: LintLevel,
    pub ambiguous_requirement: LintLevel,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawEffectConfig {
    ignored_namespaces: Option<PathPatterns>,
    trusted_boundary_namespaces: Option<PathPatterns>,
    lints: Option<RawEffectLints>,
    coverage: Option<RawCoverage>,
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawEffectLints {
    ambiguous_marker: Option<LintLevel>,
    ambiguous_requirement: Option<LintLevel>,
    invocation: Option<LintLevel>,
    operation: Option<LintLevel>,
    #[serde(default)]
    operations: BTreeMap<String, LintLevel>,
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawCoverage {
    unresolved_call_target: Option<LintLevel>,
    analysis_incomplete: Option<LintLevel>,
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "raw fields are consumed after warning collection"
)]
fn warn_unknown_fields(
    prefix: &str,
    fields: BTreeMap<String, toml::Value>,
    warnings: &mut Vec<ConfigWarning>,
) {
    for name in fields.keys() {
        warnings.push(ConfigWarning {
            field: format!("{prefix}.{name}"),
            message: String::from("unknown configuration field; ignored"),
            unknown_entry: true,
        });
    }
}

impl RawEffectConfig {
    fn apply(self, effect: &str, config: &mut EffectConfig, warnings: &mut Vec<ConfigWarning>) {
        if let Some(paths) = self.ignored_namespaces {
            config.ignored_namespaces = paths;
        }
        if let Some(paths) = self.trusted_boundary_namespaces {
            config.trusted_boundary_namespaces = paths;
        }
        warn_unknown_fields(effect, self.unknown, warnings);
        if let Some(lints) = self.lints {
            let prefix = format!("{effect}.lints");
            if let Some(level) = lints.ambiguous_marker {
                config.lints.ambiguous_marker = level;
            }
            if let Some(level) = lints.ambiguous_requirement {
                config.lints.ambiguous_requirement = level;
            }
            if let Some(level) = lints.invocation {
                config.lints.invocation = level;
            }
            if let Some(level) = lints.operation {
                config.lints.operation = level;
                for operation_level in config.lints.operations.values_mut() {
                    *operation_level = level;
                }
            }
            warn_unknown_fields(&prefix, lints.unknown, warnings);
            for (name, level) in lints.operations {
                if let Some(default) = config.lints.operations.get_mut(&name) {
                    *default = level;
                } else {
                    warnings.push(ConfigWarning {
                        field: format!("{prefix}.operations.{name}"),
                        message: String::from("unsupported effect operation; ignored"),
                        unknown_entry: true,
                    });
                }
            }
        }
        if let Some(coverage) = self.coverage {
            if let Some(level) = coverage.unresolved_call_target {
                config.coverage.unresolved_call_target = level;
            }
            if let Some(level) = coverage.analysis_incomplete {
                config.coverage.analysis_incomplete = level;
            }
            warn_unknown_fields(&format!("{effect}.coverage"), coverage.unknown, warnings);
        }
    }
}

/// Current-crate functions whose reachable effect paths should be reported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ReportRootSet {
    /// Report from public exported functions and the local executable entry point.
    #[default]
    Public,
    /// Report from every analyzable local function item.
    All,
    /// Report from these fully qualified current-crate function paths.
    Explicit(Vec<ReportRootPath>),
}

impl ReportRootSet {
    #[must_use]
    pub fn description(&self) -> String {
        match self {
            Self::Public => String::from("\"public\""),
            Self::All => String::from("\"all\""),
            Self::Explicit(roots) => match roots.len() {
                1 => String::from("1 explicit path"),
                count => format!("{count} explicit paths"),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReportRootPath {
    path: String,
    source_span: Range<usize>,
}

impl ReportRootPath {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub fn source_span(&self) -> Range<usize> {
        self.source_span.clone()
    }
}

impl PartialEq for ReportRootPath {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for ReportRootPath {}

impl<'de> Deserialize<'de> for ReportRootPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let spanned = Spanned::<String>::deserialize(deserializer)?;
        let source_span = spanned.span();
        Ok(Self {
            path: spanned.into_inner(),
            source_span,
        })
    }
}

impl<'de> Deserialize<'de> for ReportRootSet {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ReportRootSetVisitor;

        impl<'de> serde::de::Visitor<'de> for ReportRootSetVisitor {
            type Value = ReportRootSet;

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value {
                    "public" => Ok(ReportRootSet::Public),
                    "all" => Ok(ReportRootSet::All),
                    other => Err(E::custom(format!(
                        "invalid report roots: {other}, expected 'public', 'all', or an array of strings"
                    ))),
                }
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut paths = Vec::new();
                while let Some(path) = seq.next_element::<ReportRootPath>()? {
                    paths.push(path);
                }
                Ok(ReportRootSet::Explicit(paths))
            }

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(
                    formatter,
                    "a string 'public' or 'all', or an array of current-crate function paths"
                )
            }
        }

        deserializer.deserialize_any(ReportRootSetVisitor)
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse {
        path: PathBuf,
        input: String,
        source: Box<toml::de::Error>,
    },
    OverrideIo {
        path: PathBuf,
        source: std::io::Error,
    },
    OverrideParse {
        path: PathBuf,
        input: String,
        source: Box<toml::de::Error>,
    },
    OverrideGlob {
        path: PathBuf,
        source: globset::Error,
    },
    OverrideSource {
        path: PathBuf,
        source: ContractSourceOverrideError,
    },
}

#[derive(Debug)]
pub enum ContractSourceOverrideError {
    InvalidSelector(SourceContractSelectorError),
    DuplicateSelector(SourceContractSelector),
}

impl Display for ContractSourceOverrideError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSelector(source) => Display::fmt(source, formatter),
            Self::DuplicateSelector(selector) => write!(
                formatter,
                "duplicate source override for {}:{}/{}:{}:{}",
                selector.crate_name(),
                selector.version(),
                selector.path(),
                selector.start_line(),
                selector.end_line()
            ),
        }
    }
}

impl std::error::Error for ContractSourceOverrideError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSelector(source) => Some(source),
            Self::DuplicateSelector(_) => None,
        }
    }
}

impl ConfigError {
    #[must_use]
    pub fn help(&self) -> Option<&'static str> {
        let Self::Parse { source, .. } = self else {
            return None;
        };
        // Serde exposes unknown-field errors through the TOML error message.
        let message = source.message();
        (message.starts_with("unknown field `") || message.starts_with("unknown effect section `"))
            .then_some(REGENERATE_MANIFEST_HELP)
    }
}

impl Display for ConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, .. } => {
                write!(f, "failed to read {}", path.display())
            }
            Self::Parse { path, .. } => {
                write!(f, "failed to parse {}", path.display())
            }
            Self::OverrideIo { path, .. } => {
                write!(
                    f,
                    "failed to read contract override file {}",
                    path.display()
                )
            }
            Self::OverrideParse { path, .. } => {
                write!(
                    f,
                    "failed to parse contract override file {}",
                    path.display()
                )
            }
            Self::OverrideGlob { path, .. } => {
                write!(
                    f,
                    "failed to compile contract override globs in {}",
                    path.display()
                )
            }
            Self::OverrideSource { path, .. } => {
                write!(
                    f,
                    "failed to validate source contract overrides in {}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } | Self::OverrideIo { source, .. } => Some(source),
            Self::Parse { source, .. } | Self::OverrideParse { source, .. } => {
                Some(source.as_ref())
            }
            Self::OverrideGlob { source, .. } => Some(source),
            Self::OverrideSource { source, .. } => Some(source),
        }
    }
}
