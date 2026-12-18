//! Policy-neutral finding values shared by effect tracing and report adapters.

use crate::artifact::{
    CallId, CallKindFact, ContractRequirementFact, EffectKey, EffectKind, FunctionId,
    MarkerEvidenceState, SourceRangeFact,
};
use crate::effects::EffectMetadata;
use crate::report_roots::ReportRootKind;
use internment::Intern;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Selected workspace report root and stable reporting metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpretationRoot {
    pub function: FunctionId,
    pub path: String,
    pub kind: ReportRootKind,
}

/// Effect traces projected onto one selected reporting root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootInterpretation {
    pub root: InterpretationRoot,
    pub findings: Vec<InterpretedFinding>,
    pub completeness: EffectCompleteness,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectCompleteness {
    pub effects: BTreeMap<EffectKey, DomainCompleteness>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCompleteness {
    pub complete: bool,
    pub reasons: Vec<IncompleteReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncompleteReason {
    MissingBody {
        function: FunctionId,
        path: String,
        source_range: Option<SourceRangeFact>,
        sites: InterpretedSites,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpretedFinding {
    /// Saved as its key; a loaded finding is bound to its effect again.
    #[serde(with = "effect_key")]
    pub effect: EffectMetadata,
    pub kind: InterpretedFindingKind,
    pub function: FunctionId,
    pub function_path: Intern<String>,
    pub callee: Option<InterpretedCallee>,
    pub source_range: Option<SourceRangeFact>,
    pub contract_source_range: Option<SourceRangeFact>,
    pub marker_evidence: Option<MarkerEvidenceState>,
    pub sites: InterpretedSites,
    pub missing_requirements: Vec<ContractRequirementFact>,
    pub requirements: Vec<ContractRequirementFact>,
    /// Identity of this (root, effect source, effect sink) diagnostic; set for
    /// findings projected from a propagated effect trace.
    pub trace_id: Option<TraceId>,
    /// Every execution path behind this finding; filled only when explaining it.
    #[serde(skip)]
    pub paths: Vec<InterpretedPath>,
}

/// Stable identity of one traced diagnostic, rendered as 10 hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TraceId(u64);

impl TraceId {
    const DIGITS: usize = 10;
    const MASK: u64 = (1 << (4 * Self::DIGITS)) - 1;

    #[must_use]
    pub const fn from_hash(hash: u64) -> Self {
        Self(hash & Self::MASK)
    }
}

impl std::fmt::Display for TraceId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:0width$x}", self.0, width = Self::DIGITS)
    }
}

impl Serialize for TraceId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TraceId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl std::str::FromStr for TraceId {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != Self::DIGITS || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "trace ID must be exactly {} hexadecimal characters",
                Self::DIGITS
            ));
        }
        u64::from_str_radix(value, 16)
            .map(Self)
            .map_err(|error| error.to_string())
    }
}

/// One execution path from the report root to the effect source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterpretedPath {
    /// Calls in execution order; the last step is the effect source.
    pub steps: Vec<std::sync::Arc<InterpretedSite>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InterpretedCallee {
    pub function: Option<FunctionId>,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MarkerEffectSite {
    pub effect: EffectKey,
    pub operation: Option<EffectKind>,
    pub source_range: Option<SourceRangeFact>,
    pub description: String,
    pub callee_contract: Option<InterpretedCallee>,
    pub contract_source_range: Option<SourceRangeFact>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpretedSites {
    /// Deepest marker location in the reporting crate on this path.
    pub justification: Option<SourceRangeFact>,
    /// The first visible point where the report root reaches this finding.
    pub sink: Option<std::sync::Arc<InterpretedSite>>,
    /// The source operation or invocation that created this finding.
    pub source: Option<std::sync::Arc<InterpretedSite>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpretedSite {
    pub caller: FunctionId,
    pub caller_path: Intern<String>,
    pub call: CallId,
    pub kind: InterpretedSiteKind,
    pub source_range: Option<SourceRangeFact>,
    pub target: Option<FunctionId>,
    pub target_path: Option<Intern<String>>,
}

impl InterpretedSite {
    /// Name of the macro whose definition presents this site, when the call
    /// or operation comes from a macro expansion.
    #[must_use]
    pub fn presenting_macro(&self) -> Option<&str> {
        self.caller_path.strip_prefix("macro ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InterpretedSiteKind {
    Reachability(CallKindFact),
    CallbackSupplier,
    UnresolvedCallbackSupplier,
    EffectOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnresolvedCallCoverage {
    None,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnresolvedCallMechanism {
    FunctionPointer,
    DynamicDispatch,
    GenericDispatch,
    Opaque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct UnresolvedCallSite {
    pub coverage: UnresolvedCallCoverage,
    pub mechanism: UnresolvedCallMechanism,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectFindingClass {
    ConcreteOperation,
    ConcreteInvocation,
    UndocumentedInvocation,
    DocumentedObligation,
    UnresolvedCallTarget,
    AmbiguousMarker,
    AmbiguousRequirement,
    AnalysisIncomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InterpretedFindingKind {
    Operation {
        operation: EffectKind,
    },
    Invocation {
        operation: EffectKind,
    },
    UndocumentedInvocation {
        operation: EffectKind,
    },
    DocumentedObligation,
    UnresolvedCallTarget {
        site: UnresolvedCallSite,
    },
    AmbiguousRequirement {
        normalized_name: String,
    },
    AmbiguousMarker {
        justification_count: usize,
        effects: Vec<MarkerEffectSite>,
    },
}

impl InterpretedFindingKind {
    #[must_use]
    pub const fn class(&self) -> EffectFindingClass {
        match self {
            Self::Operation { .. } => EffectFindingClass::ConcreteOperation,
            Self::Invocation { .. } => EffectFindingClass::ConcreteInvocation,
            Self::UndocumentedInvocation { .. } => EffectFindingClass::UndocumentedInvocation,
            Self::DocumentedObligation => EffectFindingClass::DocumentedObligation,
            Self::UnresolvedCallTarget { .. } => EffectFindingClass::UnresolvedCallTarget,
            Self::AmbiguousRequirement { .. } => EffectFindingClass::AmbiguousRequirement,
            Self::AmbiguousMarker { .. } => EffectFindingClass::AmbiguousMarker,
        }
    }
}

/// An effect's metadata is static policy, so only its key is saved. Loading
/// leaves the other fields empty until the finding is bound to its effect.
mod effect_key {
    use super::{EffectKey, EffectMetadata};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        metadata: &EffectMetadata,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        metadata.key.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<EffectMetadata, D::Error> {
        Ok(EffectMetadata {
            key: EffectKey::deserialize(deserializer)?,
            obligation: "",
            justification: "",
            uses_enclosing_scope_marker: false,
        })
    }
}
