//! Policy-neutral finding values shared by effect tracing and report adapters.

use crate::artifact::{
    CallId, CallKindFact, ContractRequirementFact, EffectKey, EffectKind, FunctionId,
    MarkerEvidenceState, SourceRangeFact,
};
use crate::effects::EffectMetadata;
use crate::report_roots::ReportRootKind;
use serde::Serialize;
use std::collections::BTreeMap;

/// Selected workspace report root and stable reporting metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpretedFinding {
    pub effect: EffectMetadata,
    pub kind: InterpretedFindingKind,
    pub function: FunctionId,
    pub function_path: String,
    pub callee: Option<InterpretedCallee>,
    pub source_range: Option<SourceRangeFact>,
    pub contract_source_range: Option<SourceRangeFact>,
    pub marker_evidence: Option<MarkerEvidenceState>,
    pub sites: InterpretedSites,
    pub missing_requirements: Vec<ContractRequirementFact>,
    pub requirements: Vec<ContractRequirementFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InterpretedCallee {
    pub function: Option<FunctionId>,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MarkerEffectSite {
    pub effect: EffectKey,
    pub operation: Option<EffectKind>,
    pub source_range: Option<SourceRangeFact>,
    pub description: String,
    pub callee_contract: Option<InterpretedCallee>,
    pub contract_source_range: Option<SourceRangeFact>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterpretedSites {
    /// Deepest marker location in the reporting crate on this path.
    pub justification: Option<SourceRangeFact>,
    /// The first visible point where the report root reaches this finding.
    pub sink: Option<std::sync::Arc<InterpretedSite>>,
    /// The source operation or invocation that created this finding.
    pub source: Option<std::sync::Arc<InterpretedSite>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpretedSite {
    pub caller: FunctionId,
    pub caller_path: String,
    pub call: CallId,
    pub kind: InterpretedSiteKind,
    pub source_range: Option<SourceRangeFact>,
    pub target: Option<FunctionId>,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum InterpretedSiteKind {
    Reachability(CallKindFact),
    CallbackSupplier,
    UnresolvedCallbackSupplier,
    EffectOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnresolvedCallCoverage {
    None,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnresolvedCallMechanism {
    FunctionPointer,
    DynamicDispatch,
    GenericDispatch,
    Opaque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
