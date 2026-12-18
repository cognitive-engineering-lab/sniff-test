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

use itertools::Itertools;
use std::collections::{BTreeMap, btree_map::Entry};
use std::fmt::{Debug, Display, Formatter};
use std::ops::Range;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::contracts::{ContractDocOverrides, SourceContractSelector, SourceContractSelectorError};
use crate::path_patterns::PathPatterns;

pub const DEFAULT_MANIFEST_FILE: &str = "sniff-test.toml";
/// Built-in configuration. A `sniff-test.toml` overrides it key by key.
pub const DEFAULT_CONFIG: &str = include_str!("../default-config.toml");

/// List entry that splices in the key's value from the layer beneath.
pub const DEFAULT_LIST_MARKER: &str = "$default";

const UNKNOWN_ENTRY_HELP: &str = "The field may be outdated or misspelled; remove it from sniff-test.toml to use the default. Supported options are listed in default-config.toml.";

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

/// One configuration layer. Every present value replaces the value beneath it;
/// absent values keep it, so nested tables merge and scalars/arrays replace.
#[derive(Deserialize, Default)]
struct RawSniffTestConfig {
    compiler: Option<RawCompilerConfig>,
    analysis: Option<RawAnalysisConfig>,
    contracts: Option<RawContractsConfig>,
    #[serde(flatten)]
    effects: BTreeMap<String, toml::Value>,
}

impl SniffTestConfig {
    fn apply_layer(&mut self, raw: RawSniffTestConfig) -> Result<(), String> {
        if let Some(compiler) = raw.compiler {
            compiler.apply(&mut self.compiler);
        }
        if let Some(analysis) = raw.analysis {
            analysis.apply(&mut self.analysis)?;
        }
        if let Some(contracts) = raw.contracts {
            contracts.apply(&mut self.contracts)?;
        }
        self.warnings
            .retain(|warning| warning.field != "analysis.source-crates");
        if self
            .analysis
            .source_crates
            .as_ref()
            .is_some_and(Vec::is_empty)
        {
            self.warnings.push(ConfigWarning {
                field: String::from("analysis.source-crates"),
                message: String::from("no source crate is selected"),
                unknown_entry: false,
            });
        }
        for (name, effect) in raw.effects {
            let Some(config) = self.effects.get_mut(&name) else {
                return Err(format!("unknown effect section `{name}`"));
            };
            let effect: RawEffectConfig = effect
                .try_into()
                .map_err(|error| format!("in section `{name}`: {error}"))?;
            effect
                .apply(&name, config, &mut self.warnings)
                .map_err(|error| format!("in section `{name}`: {error}"))?;
        }
        Ok(())
    }

    fn apply_str(&mut self, source: &str) -> Result<(), toml::de::Error> {
        let raw: RawSniffTestConfig = toml::from_str(source)?;
        self.apply_layer(raw).map_err(serde::de::Error::custom)
    }

    #[must_use]
    pub fn effect(&self, name: &str) -> &EffectConfig {
        self.effects
            .get(name)
            .unwrap_or_else(|| panic!("unregistered effect `{name}`"))
    }

    /// The built-in configuration: registered effect defaults overlaid with
    /// [`DEFAULT_CONFIG`].
    ///
    /// # Panics
    ///
    /// Panics when [`DEFAULT_CONFIG`] does not parse against `effect_defaults`.
    #[must_use]
    pub fn builtin(effect_defaults: BTreeMap<String, EffectConfig>) -> Self {
        let mut config = Self {
            effects: effect_defaults,
            ..Self::default()
        };
        config
            .apply_str(DEFAULT_CONFIG)
            .unwrap_or_else(|error| panic!("built-in default configuration is invalid: {error}"));
        // Default values have no source location in the user's manifest.
        let report_roots = config.analysis.report_roots.get_ref().clone();
        config.analysis.report_roots = Spanned::new(0..0, report_roots);
        config
    }

    /// Loads the built-in configuration, overridden by the manifest at `path`
    /// when one is given.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be read, contains unsupported
    /// syntax, or references contract override files that cannot be loaded.
    pub fn load(
        path: Option<&Path>,
        effect_defaults: BTreeMap<String, EffectConfig>,
    ) -> Result<Self, ConfigError> {
        let mut config = Self::builtin(effect_defaults);
        let Some(path) = path else {
            return Ok(config);
        };
        let source = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        config
            .apply_str(&source)
            .map_err(|error| ConfigError::Parse {
                path: path.to_owned(),
                input: source,
                source: Box::new(error),
            })?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        config.contracts.load_overrides(base_dir)?;
        Ok(config)
    }

    /// Parses `source` as a manifest layered over [`Self::builtin`].
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest contains unsupported syntax.
    pub fn from_overrides_str(
        source: &str,
        effect_defaults: BTreeMap<String, EffectConfig>,
    ) -> Result<Self, toml::de::Error> {
        let mut config = Self::builtin(effect_defaults);
        config.apply_str(source)?;
        Ok(config)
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
            eprintln!("help: {UNKNOWN_ENTRY_HELP}");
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContractsConfig {
    /// TOML files containing synthetic rustdoc markdown overrides.
    pub override_files: Vec<PathBuf>,
    pub overrides: ContractDocOverrides,
    resolved_override_files: Vec<PathBuf>,
}

impl ContractsConfig {
    #[must_use]
    pub fn resolved_override_files(&self) -> &[PathBuf] {
        &self.resolved_override_files
    }

    fn load_overrides(&mut self, base_dir: &Path) -> Result<(), ConfigError> {
        if self.override_files.is_empty() {
            return Ok(());
        }
        let (mut entries, mut source_entries) = std::mem::take(&mut self.overrides).into_entries();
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
                .resolve(&mut source_entries)
                .map_err(|source| ConfigError::OverrideSource {
                    path: path.clone(),
                    source,
                })?;
            PathPatterns::new(
                file_entries
                    .iter()
                    .map(|(pattern, _)| pattern.clone())
                    .collect(),
            )
            .map_err(|source| ConfigError::OverrideGlob {
                path: path.clone(),
                source,
            })?;
            entries.extend(file_entries);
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

impl ContractDocOverrideEntries {
    fn resolve(
        self,
        sources: &mut BTreeMap<SourceContractSelector, String>,
    ) -> Result<Vec<(String, String)>, ContractSourceOverrideError> {
        use ContractSourceOverrideError::*;

        for (crate_name, versions) in self.crates {
            SourceContractSelector::validate_crate_name(&crate_name).map_err(InvalidSelector)?;
            for (version, locations) in versions {
                SourceContractSelector::validate_version(&version).map_err(InvalidSelector)?;
                for (location, markdown) in locations {
                    let selector = SourceContractSelector::parse(&crate_name, &version, &location)
                        .map_err(InvalidSelector)?;
                    match sources.entry(selector) {
                        Entry::Vacant(entry) => {
                            entry.insert(normalize_override_markdown(&markdown));
                        }
                        Entry::Occupied(entry) => {
                            return Err(DuplicateSelector(entry.key().clone()));
                        }
                    }
                }
            }
        }
        Ok(self
            .namespaces
            .into_iter()
            .map(|(pattern, markdown)| (pattern, normalize_override_markdown(&markdown)))
            .collect())
    }
}

fn normalize_override_markdown(markdown: &str) -> String {
    if markdown.is_empty() {
        return String::new();
    }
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
    pub(crate) fn trusts_path(&self, path: &str) -> bool {
        self.trusted_boundary_namespaces.best_match(path).is_some()
            || self.ignored_namespaces.best_match(path).is_some()
    }

    #[must_use]
    pub fn builder() -> EffectConfigBuilder {
        EffectConfigBuilder::default()
    }

    #[must_use]
    pub fn operation_lint(&self, operation: Option<&str>) -> LintLevel {
        operation
            .and_then(|kind| self.lints.operations.get(kind))
            .copied()
            .unwrap_or(self.lints.operation)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RawCompilerConfig {
    overflow_checks: Option<OverflowChecks>,
    inline_mir: Option<MirInlining>,
}

impl RawCompilerConfig {
    fn apply(self, config: &mut CompilerConfig) {
        if let Some(value) = self.overflow_checks {
            config.overflow_checks = value;
        }
        if let Some(value) = self.inline_mir {
            config.inline_mir = value;
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RawAnalysisConfig {
    report_roots: Option<Spanned<RawReportRoots>>,
    source_crates: Option<ListLayer<String>>,
    marker_probing: Option<MarkerProbing>,
    effect_doc_matching: Option<EffectDocMatching>,
    lints: Option<RawAnalysisLints>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RawAnalysisLints {
    undocumented_effect_invocation: Option<LintLevel>,
}

impl RawAnalysisConfig {
    fn apply(self, config: &mut AnalysisConfig) -> Result<(), String> {
        if let Some(value) = self.report_roots {
            let span = value.span();
            let roots = match value.into_inner() {
                RawReportRoots::Keyword(roots) => roots,
                RawReportRoots::List(layer) => {
                    let base = match config.report_roots.get_ref() {
                        ReportRootSet::Explicit(paths) => Some(paths.as_slice()),
                        ReportRootSet::Public | ReportRootSet::All => None,
                    };
                    ReportRootSet::Explicit(layer.resolve(base, "analysis.report-roots")?)
                }
            };
            config.report_roots = Spanned::new(span, roots);
        }
        if let Some(layer) = self.source_crates {
            config.source_crates =
                Some(layer.resolve(config.source_crates.as_deref(), "analysis.source-crates")?);
        }
        if let Some(value) = self.marker_probing {
            config.marker_probing = value;
        }
        if let Some(value) = self.effect_doc_matching {
            config.effect_doc_matching = value;
        }
        if let Some(lints) = self.lints
            && let Some(value) = lints.undocumented_effect_invocation
        {
            config.lints.undocumented_effect_invocation = value;
        }
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct RawContractsConfig {
    override_files: Option<ListLayer<PathBuf>>,
    overrides: Option<ContractDocOverrideEntries>,
}

impl RawContractsConfig {
    fn apply(self, config: &mut ContractsConfig) -> Result<(), String> {
        if let Some(layer) = self.override_files {
            config.override_files =
                layer.resolve(Some(&config.override_files), "contracts.override-files")?;
        }
        if let Some(overrides) = self.overrides {
            let mut sources = BTreeMap::new();
            let entries = overrides
                .resolve(&mut sources)
                .map_err(|error| format!("in contracts.overrides: {error}"))?;
            config.overrides = ContractDocOverrides::with_source_entries(entries, sources)
                .map_err(|error| format!("in contracts.overrides: {error}"))?;
        }
        Ok(())
    }
}

/// A list-valued configuration layer. Without [`DEFAULT_LIST_MARKER`] the
/// list replaces the value beneath; with it, the value beneath is spliced in at
/// the marker's position.
#[derive(Debug)]
struct ListLayer<T> {
    before: Vec<T>,
    after: Option<Vec<T>>,
}

trait ListItem: for<'de> Deserialize<'de> {
    fn is_default_marker(&self) -> bool;
}

impl ListItem for String {
    fn is_default_marker(&self) -> bool {
        self == DEFAULT_LIST_MARKER
    }
}

impl ListItem for PathBuf {
    fn is_default_marker(&self) -> bool {
        self.as_os_str() == DEFAULT_LIST_MARKER
    }
}

impl ListItem for ReportRootPath {
    fn is_default_marker(&self) -> bool {
        self.path == DEFAULT_LIST_MARKER
    }
}

impl<T: ListItem> ListLayer<T> {
    fn from_seq<'de, A: serde::de::SeqAccess<'de>>(mut seq: A) -> Result<Self, A::Error> {
        let mut layer = Self {
            before: Vec::new(),
            after: None,
        };
        while let Some(item) = seq.next_element::<T>()? {
            if item.is_default_marker() {
                if layer.after.is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "\"{DEFAULT_LIST_MARKER}\" may appear at most once in a list"
                    )));
                }
                layer.after = Some(Vec::new());
            } else if let Some(after) = &mut layer.after {
                after.push(item);
            } else {
                layer.before.push(item);
            }
        }
        Ok(layer)
    }

    fn resolve(self, base: Option<&[T]>, key: &str) -> Result<Vec<T>, String>
    where
        T: Clone,
    {
        let Some(after) = self.after else {
            return Ok(self.before);
        };
        let Some(base) = base else {
            return Err(format!(
                "\"{DEFAULT_LIST_MARKER}\" cannot be used in `{key}`: its default is not a list"
            ));
        };
        let mut items = self.before;
        items.extend_from_slice(base);
        items.extend(after);
        Ok(items)
    }
}

impl<'de, T: ListItem> Deserialize<'de> for ListLayer<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ListLayerVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: ListItem> serde::de::Visitor<'de> for ListLayerVisitor<T> {
            type Value = ListLayer<T>;

            fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
                write!(formatter, "an array")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<Self::Value, A::Error> {
                ListLayer::from_seq(seq)
            }
        }

        deserializer.deserialize_seq(ListLayerVisitor(std::marker::PhantomData))
    }
}

/// A `report-roots` layer: a keyword, or a list of paths.
#[derive(Debug)]
enum RawReportRoots {
    Keyword(ReportRootSet),
    List(ListLayer<ReportRootPath>),
}

impl<'de> Deserialize<'de> for RawReportRoots {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawReportRootsVisitor;

        impl<'de> serde::de::Visitor<'de> for RawReportRootsVisitor {
            type Value = RawReportRoots;

            fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
                write!(
                    formatter,
                    "a string 'public' or 'all', or an array of current-crate function paths"
                )
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "public" => Ok(RawReportRoots::Keyword(ReportRootSet::Public)),
                    "all" => Ok(RawReportRoots::Keyword(ReportRootSet::All)),
                    other => Err(E::custom(format!(
                        "invalid report roots: {other}, expected 'public', 'all', or an array of strings"
                    ))),
                }
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                seq: A,
            ) -> Result<Self::Value, A::Error> {
                ListLayer::from_seq(seq).map(RawReportRoots::List)
            }
        }

        deserializer.deserialize_any(RawReportRootsVisitor)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RawEffectConfig {
    ignored_namespaces: Option<ListLayer<String>>,
    trusted_boundary_namespaces: Option<ListLayer<String>>,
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
    fn apply(
        self,
        effect: &str,
        config: &mut EffectConfig,
        warnings: &mut Vec<ConfigWarning>,
    ) -> Result<(), String> {
        for (layer, patterns, key) in [
            (
                self.ignored_namespaces,
                &mut config.ignored_namespaces,
                "ignored-namespaces",
            ),
            (
                self.trusted_boundary_namespaces,
                &mut config.trusted_boundary_namespaces,
                "trusted-boundary-namespaces",
            ),
        ] {
            if let Some(layer) = layer {
                let resolved =
                    layer.resolve(Some(patterns.patterns()), &format!("{effect}.{key}"))?;
                *patterns = PathPatterns::new(resolved).map_err(|error| error.to_string())?;
            }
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
        Ok(())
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
            .then_some(UNKNOWN_ENTRY_HELP)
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
