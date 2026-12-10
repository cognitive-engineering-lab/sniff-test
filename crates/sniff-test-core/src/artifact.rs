//! Direct, versioned, policy-neutral facts persisted for cross-crate tracing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub use crate::namespace::{StableDefPathHash, StableInstanceHash};

/// Policy-neutral facts extracted from one rustc artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ArtifactFacts {
    pub functions: Vec<FunctionFact>,
    pub source_files: Vec<SourceFileFact>,
    /// Definition-site locations for locally declared functions, including
    /// declarations that intentionally have no Rust body.
    pub definitions: Vec<DefinitionSourceFact>,
}

impl ArtifactFacts {
    /// Builds facts in their deterministic serialized order.
    #[must_use]
    pub fn new(functions: Vec<FunctionFact>, source_files: Vec<SourceFileFact>) -> Self {
        Self::with_definitions(functions, source_files, Vec::new())
    }

    /// Builds facts with definition-site source provenance.
    #[must_use]
    pub fn with_definitions(
        functions: Vec<FunctionFact>,
        source_files: Vec<SourceFileFact>,
        definitions: Vec<DefinitionSourceFact>,
    ) -> Self {
        let mut artifact = Self {
            functions,
            source_files,
            definitions,
        };
        artifact.canonicalize();
        artifact
    }

    /// Sorts set-like collections and removes duplicates where identity is not
    /// itself a fact.
    pub fn canonicalize(&mut self) {
        self.source_files
            .sort_by(|left, right| left.id.cmp(&right.id));
        self.definitions
            .sort_by_key(|definition| definition.definition);
        self.functions.sort_by_key(|body| body.function);
        for body in &mut self.functions {
            canonicalize_attributes(&mut body.attributes);
            if let Some(declaration) = &mut body.contract_declaration {
                canonicalize_function_target(declaration);
            }
            body.calls.sort_by_key(|call| call.id);
            body.effects.sort_by_key(|effect| effect.id);
            body.markers.sort_by_key(|marker| marker.id);
            body.unverified_marker_probes.sort();

            for call in &mut body.calls {
                sort_and_deduplicate(&mut call.invocation_effects);
                if let Some(target) = &mut call.declaration_target {
                    canonicalize_function_target(target);
                }
                canonicalize_call_target(&mut call.target);
            }
            for marker in &mut body.markers {
                sort_and_deduplicate(&mut marker.applicable_probing);
            }
        }
    }

    /// Resolves an exact function body, falling back to the generic definition
    /// only when no matching exact body satisfies the lookup.
    #[must_use]
    pub fn function_body(&self, function: FunctionId) -> Option<&FunctionFact> {
        self.function_body_matching(function, |_| true)
    }

    /// Resolves only facts extracted by the function's defining artifact.
    ///
    /// A consumer-instantiation overlay takes precedence for ordinary lookup,
    /// but does not hide a generic defining body from this lookup.
    #[must_use]
    pub fn defining_function_body(&self, function: FunctionId) -> Option<&FunctionFact> {
        self.function_body_matching(function, |body| {
            matches!(body.provenance, FunctionFactProvenance::DefiningArtifact)
        })
    }

    /// Unions every observed namespace alias for each stable definition.
    ///
    /// Bodies and target metadata can describe the same definition through
    /// different re-export or session paths. Policy consumers must choose from
    /// the complete definition-level candidate set instead of letting artifact
    /// occurrence order choose a path implicitly.
    #[must_use]
    pub fn definition_namespace_index(&self) -> DefinitionNamespaceIndex {
        let mut candidates = BTreeMap::<StableDefPathHash, BTreeSet<String>>::new();
        for body in &self.functions {
            extend_definition_namespace_candidates(
                &mut candidates,
                body.function,
                &body.attributes.namespace_candidates,
            );
            if let Some(declaration) = &body.contract_declaration {
                extend_target_namespace_candidates(&mut candidates, declaration);
            }
            for call in &body.calls {
                if let Some(target) = call.target.function_target() {
                    extend_target_namespace_candidates(&mut candidates, target);
                }
                if let Some(declaration) = &call.declaration_target {
                    extend_target_namespace_candidates(&mut candidates, declaration);
                }
            }
        }
        DefinitionNamespaceIndex {
            candidates: candidates
                .into_iter()
                .map(|(definition, candidates)| (definition, candidates.into_iter().collect()))
                .collect(),
        }
    }

    /// Resolves source evidence from the defining body when one is available.
    /// Consumer-instantiation overlays provide call topology, but must not
    /// replace the defining artifact's observation of its own source.
    #[must_use]
    pub fn source_marker_evidence_state(
        &self,
        function: FunctionId,
        kind: AnnotationFactKind,
        target: AnnotationTargetFact,
        probing: AnnotationProbingFact,
    ) -> Option<MarkerEvidenceState> {
        let selected = self.function_body(function)?;
        if let Some(defining) = self.defining_function_body(function) {
            if std::ptr::eq(selected, defining) {
                return defining.marker_evidence_state(kind, target, probing);
            }
            let (matched, evidence) =
                projected_marker_evidence(selected, defining, &kind, target, probing);
            if matched {
                return evidence;
            }
        }
        selected.marker_evidence_state(kind, target, probing)
    }

    fn function_body_matching(
        &self,
        function: FunctionId,
        predicate: impl Fn(&FunctionFact) -> bool,
    ) -> Option<&FunctionFact> {
        function.resolution_candidates().find_map(|candidate| {
            let index = self
                .functions
                .binary_search_by_key(&candidate, |body| body.function)
                .ok()?;
            let body = &self.functions[index];
            predicate(body).then_some(body)
        })
    }
}

/// Every namespace path observed for one stable function definition.
///
/// Compiler sessions and re-exports can expose the same definition through
/// different paths. Policy interpretation must use this definition-level view
/// so an arbitrary body or call-target occurrence cannot decide the boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefinitionNamespaceIndex {
    candidates: BTreeMap<StableDefPathHash, Vec<String>>,
}

impl DefinitionNamespaceIndex {
    #[must_use]
    pub fn candidates(&self, function: FunctionId) -> &[String] {
        self.candidates
            .get(&function.def_path_hash)
            .map_or(&[], Vec::as_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&StableDefPathHash, &[String])> + '_ {
        self.candidates
            .iter()
            .map(|(definition, candidates)| (definition, candidates.as_slice()))
    }
}

fn extend_target_namespace_candidates(
    candidates: &mut BTreeMap<StableDefPathHash, BTreeSet<String>>,
    target: &FunctionTargetFact,
) {
    extend_definition_namespace_candidates(
        candidates,
        target.function,
        &target.attributes.namespace_candidates,
    );
}

fn extend_definition_namespace_candidates(
    candidates: &mut BTreeMap<StableDefPathHash, BTreeSet<String>>,
    function: FunctionId,
    observed: &[String],
) {
    candidates
        .entry(function.def_path_hash)
        .or_default()
        .extend(observed.iter().cloned());
}

fn projected_marker_evidence(
    selected: &FunctionFact,
    defining: &FunctionFact,
    kind: &AnnotationFactKind,
    target: AnnotationTargetFact,
    probing: AnnotationProbingFact,
) -> (bool, Option<MarkerEvidenceState>) {
    match target {
        AnnotationTargetFact::Call(id) => {
            let Some(selected_call) = selected.calls.iter().find(|call| call.id == id) else {
                return (false, None);
            };
            aggregate_marker_evidence(
                defining,
                kind,
                defining
                    .calls
                    .iter()
                    .filter(|call| same_call_source_site(call, selected_call))
                    .map(|call| AnnotationTargetFact::Call(call.id)),
                probing,
            )
        }
        AnnotationTargetFact::Effect(id) => {
            let Some(selected_effect) = selected.effects.iter().find(|effect| effect.id == id)
            else {
                return (false, None);
            };
            aggregate_marker_evidence(
                defining,
                kind,
                defining
                    .effects
                    .iter()
                    .filter(|effect| same_effect_source_site(effect, selected_effect))
                    .map(|effect| AnnotationTargetFact::Effect(effect.id)),
                probing,
            )
        }
        AnnotationTargetFact::Function(_) => (false, None),
    }
}

fn aggregate_marker_evidence(
    body: &FunctionFact,
    kind: &AnnotationFactKind,
    targets: impl Iterator<Item = AnnotationTargetFact>,
    probing: AnnotationProbingFact,
) -> (bool, Option<MarkerEvidenceState>) {
    let mut matched = false;
    let mut aggregate: Option<MarkerEvidenceState> = None;
    for target in targets {
        if let Some(evidence) = body.marker_evidence_state(kind.clone(), target, probing) {
            matched = true;
            aggregate = Some(match aggregate {
                Some(prior) => prior.merge(evidence),
                None => evidence,
            });
        }
    }
    (matched, aggregate)
}

#[must_use]
pub fn same_call_source_site(left: &CallFact, right: &CallFact) -> bool {
    has_stable_call_source_site(left)
        && has_stable_call_source_site(right)
        && left.source_range == right.source_range
        && left.expanded_range == right.expanded_range
        && left.callee_range == right.callee_range
        && same_macro_provenance(&left.macro_expansions, &right.macro_expansions)
}

fn same_effect_source_site(left: &EffectFact, right: &EffectFact) -> bool {
    has_stable_effect_source_site(left)
        && has_stable_effect_source_site(right)
        && left.kind == right.kind
        && left.source_range == right.source_range
        && left.expanded_range == right.expanded_range
        && same_macro_provenance(&left.macro_expansions, &right.macro_expansions)
}

fn has_stable_call_source_site(call: &CallFact) -> bool {
    call.source_range.is_some()
        || call.expanded_range.is_some()
        || call.callee_range.is_some()
        || call
            .macro_expansions
            .iter()
            .any(|frame| frame.source_range.is_some())
}

fn has_stable_effect_source_site(effect: &EffectFact) -> bool {
    effect.source_range.is_some()
        || effect.expanded_range.is_some()
        || effect
            .macro_expansions
            .iter()
            .any(|frame| frame.source_range.is_some())
}

/// Stable identity for a generic definition or one exact rustc instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FunctionId {
    pub def_path_hash: StableDefPathHash,
    pub instance_hash: Option<StableInstanceHash>,
}

impl FunctionId {
    #[must_use]
    pub const fn generic(def_path_hash: StableDefPathHash) -> Self {
        Self {
            def_path_hash,
            instance_hash: None,
        }
    }

    #[must_use]
    pub const fn exact(
        def_path_hash: StableDefPathHash,
        instance_hash: StableInstanceHash,
    ) -> Self {
        Self {
            def_path_hash,
            instance_hash: Some(instance_hash),
        }
    }

    /// Yields lookup identities in precedence order: the requested identity,
    /// followed by its generic definition when the request is exact.
    pub fn resolution_candidates(self) -> impl Iterator<Item = Self> {
        std::iter::once(self).chain(
            self.instance_hash
                .map(|_| Self::generic(self.def_path_hash)),
        )
    }
}

/// Complete extracted body facts for one function identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FunctionFact {
    pub function: FunctionId,
    /// Why this artifact owns the serialized body facts.
    pub provenance: FunctionFactProvenance,
    /// A callable adapter whose effect attribution follows its instantiation context.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_fn_ptr_shim: bool,
    pub display_path: String,
    pub attributes: FunctionAttributesFact,
    /// Trait/interface declaration whose contract is the fallback for this
    /// implementation when the implementation has none in a domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_declaration: Option<FunctionTargetFact>,
    pub source_range: Option<SourceRangeFact>,
    pub calls: Vec<CallFact>,
    pub effects: Vec<EffectFact>,
    pub markers: Vec<AnnotationFact>,
    /// Sparse negative probe facts. Present markers remain represented by
    /// [`AnnotationFact`], while the absence of both records is verified
    /// absence under this cache format's complete-probing invariant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_marker_probes: Vec<UnverifiedMarkerProbeFact>,
}

impl FunctionFact {
    #[allow(
        clippy::needless_pass_by_value,
        reason = "fact keys are owned values throughout artifact lookup"
    )]
    #[must_use]
    pub fn marker_evidence_state(
        &self,
        kind: AnnotationFactKind,
        target: AnnotationTargetFact,
        probing: AnnotationProbingFact,
    ) -> Option<MarkerEvidenceState> {
        if !self.has_marker_probe_key(&kind, target) {
            return None;
        }
        if self.markers.iter().any(|marker| {
            marker.kind == kind
                && marker.target == target
                && marker.applicable_probing.contains(&probing)
        }) {
            Some(MarkerEvidenceState::Present)
        } else if let Some(probe) = self
            .unverified_marker_probes
            .iter()
            .find(|probe| probe.kind == kind && probe.target == target && probe.probing == probing)
        {
            Some(MarkerEvidenceState::Unverified(probe.reason))
        } else {
            Some(MarkerEvidenceState::VerifiedAbsent)
        }
    }

    fn has_marker_probe_key(
        &self,
        kind: &AnnotationFactKind,
        target: AnnotationTargetFact,
    ) -> bool {
        if kind.role != AnnotationRole::Justification {
            return false;
        }
        match target {
            AnnotationTargetFact::Call(id) => self.calls.iter().any(|call| call.id == id),
            AnnotationTargetFact::Effect(id) => self
                .effects
                .iter()
                .find(|effect| effect.id == id)
                .is_some_and(|effect| effect.effect == kind.effect),
            AnnotationTargetFact::Function(_) => false,
        }
    }
}

/// Provenance for one body in an artifact facts.
///
/// Most bodies are definitions owned by the artifact's crate. A consumer
/// overlay records a body extracted from another crate. Substituted instances
/// retain exact consumer-context identities; unsubstituted bodies share their
/// definition identity and serve as fallback when defining facts are absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum FunctionFactProvenance {
    DefiningArtifact,
    ConsumerInstantiation { consumer_stable_crate_id: u64 },
}

/// Function metadata needed for root selection and policy interpretation.
#[allow(
    clippy::struct_excessive_bools,
    reason = "these independent compiler facts are serialized facts fields, not mutually exclusive state"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FunctionAttributesFact {
    pub is_unsafe: bool,
    pub is_exported: bool,
    /// Whether the definition provides a Rust body that an owning artifact facts
    /// is expected to contain. Required trait methods and foreign
    /// declarations are intentional graph boundaries.
    pub has_rust_body: bool,
    /// The declaration belongs to the current crate but has no Rust body.
    ///
    /// Foreign calls remain policy-neutral call facts. They may still require
    /// a safety justification or match an explicit panic boundary policy, but
    /// absence of a Rust MIR body is intentional rather than incomplete facts.
    pub is_foreign: bool,
    pub namespace_candidates: Vec<String>,
}

/// Stable source-file identity and integrity metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SourceFileId(String);

impl SourceFileId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SourceFileFact {
    pub id: SourceFileId,
    pub filename: String,
    /// Canonical `/`-separated path relative to this Cargo package root.
    /// Virtual, imported, out-of-package, and non-UTF-8 files have no path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_path: Option<String>,
    pub content_hash: String,
    pub byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SourceRangeFact {
    pub file: SourceFileId,
    pub byte_start: u64,
    pub byte_end: u64,
}

/// Extraction-time definition location independent of source availability at
/// report time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DefinitionSourceFact {
    pub definition: StableDefPathHash,
    pub display_path: String,
    pub source_range: SourceRangeFact,
    /// One-based physical source line containing the definition start.
    pub start_line: u32,
}

macro_rules! local_id {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(u32);

        impl $name {
            #[must_use]
            pub const fn new(value: u32) -> Self {
                Self(value)
            }
        }
    };
}

local_id!(CallId);
local_id!(CallSiteId);
local_id!(EffectId);
local_id!(MarkerId);
local_id!(EffectGroupId);

macro_rules! local_index {
    ($name:ident) => {
        impl $name {
            #[must_use]
            pub const fn index(self) -> u32 {
                self.0
            }
        }
    };
}

local_index!(CallId);
local_index!(CallSiteId);
local_index!(EffectId);
local_index!(MarkerId);

/// Evidence for a supplied callback becomes eligible when its provider is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallbackBoundary {
    ClosureOwner(StableDefPathHash),
    FunctionParameter(u32),
    Unknown,
}

/// How a type argument binds a named callable before caller substitution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallableArgument {
    pub callee_parameter: u32,
    /// A forwarded type parameter, or None for an explicitly selected function item.
    pub caller_parameter: Option<u32>,
}

/// One graph edge emitted while expanding a function body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CallFact {
    /// Final-callsite anchors in priority order: callee, call, immediate statement.
    /// These preserve source-local override lookup across cached dependencies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marker_anchor_ranges: Vec<SourceRangeFact>,
    /// Invocation of behavior supplied through a callable type parameter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_boundary: Option<CallbackBoundary>,
    /// Generic arguments that select a function item or forward a caller parameter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callable_arguments: Vec<CallableArgument>,
    pub id: CallId,
    /// Artifact-local identity of one source call occurrence. Multiple lowered
    /// invocation edges can share this value.
    pub call_site: CallSiteId,
    pub kind: CallKindFact,
    /// Artifact-local identity of the source-level effect scope (or standalone
    /// call site) reported by the selected extraction passes.
    pub effect_group: Option<EffectGroupId>,
    /// Concrete invocation effects emitted by registered compiler passes.
    ///
    /// The call remains policy-neutral: each fact records the effect that
    /// classified this edge as a source, while shared tracking owns graph
    /// lookup, filtering, propagation, and diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocation_effects: Vec<InvocationEffectFact>,
    /// Whether the compiler owns the relevant context, suppressing a
    /// user-authored justification obligation. Consumer-instantiation overlays
    /// reconcile this fact from the defining artifact.
    pub suppressed_by_compiler_context: bool,
    /// Preferred presentation location. For macro-expanded calls this is the
    /// outermost available invocation site.
    pub source_range: Option<SourceRangeFact>,
    /// The semantic call location after macro expansion. This remains
    /// separate from presentation provenance so exact call reconciliation is
    /// stable across workspace and dependency artifacts.
    pub expanded_range: Option<SourceRangeFact>,
    /// Ordered outermost-to-innermost macro expansions that produced this
    /// semantic call.
    pub macro_expansions: Vec<MacroExpansionFact>,
    pub callee_range: Option<SourceRangeFact>,
    /// Invocation-local classification for an unresolved indirect call.
    ///
    /// This deliberately carries no erased type or trait key: compatible
    /// callables observed elsewhere are not proof that they target this call.
    pub indirect_kind: Option<IndirectCallKindFact>,
    /// Trait/interface declaration retained from THIR when every matched raw
    /// call fact agrees on one definition.
    ///
    /// Trait calls retain their declaration here even when [`Self::target`]
    /// resolves to a concrete impl. Interpretation prefers the impl's contract
    /// and falls back to this declaration contract. This metadata never changes
    /// traversal.
    pub declaration_target: Option<FunctionTargetFact>,
    pub target: CallTargetFact,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InvocationEffectFact {
    pub effect: EffectKey,
    pub kind: EffectKind,
    pub effect_group: Option<EffectGroupId>,
    pub requires_documented_obligation: bool,
}

/// One macro definition and source invocation on the path to a semantic fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct MacroExpansionFact {
    pub macro_def: StableDefPathHash,
    pub display_path: String,
    pub source_range: Option<SourceRangeFact>,
}

#[must_use]
pub fn same_macro_provenance(left: &[MacroExpansionFact], right: &[MacroExpansionFact]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            left.macro_def == right.macro_def && left.source_range == right.source_range
        })
}

/// Minimal edge classes retained by effect interpretation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallKindFact {
    /// Argument execution described by a library behavior model.
    ModeledCall,
    DirectCall,
    TailCall,
    Drop,
    /// Explicit call to `drop_in_place`, with a site-specific API contract.
    DropInPlace,
    MacroExpansion,
    ConstBody,
    Assert,
    IndirectCall,
}

impl CallKindFact {
    pub(crate) const fn is_invocation(self) -> bool {
        matches!(
            self,
            Self::ConstBody
                | Self::ModeledCall
                | Self::DirectCall
                | Self::TailCall
                | Self::Drop
                | Self::DropInPlace
                | Self::IndirectCall
        )
    }
}

/// Compiler classification of one unresolved invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IndirectCallKindFact {
    FunctionPointer,
    DynamicDispatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "target")]
pub enum CallTargetFact {
    Function(FunctionTargetFact),
    OpaqueBoundary {
        description: String,
        target: Option<OpaqueTargetFact>,
    },
}

impl CallTargetFact {
    /// Returns the stable callable metadata carried by this target, if any.
    #[must_use]
    pub fn function_target(&self) -> Option<&FunctionTargetFact> {
        match self {
            Self::Function(target) => Some(target),
            Self::OpaqueBoundary { target, .. } => {
                target.as_ref().map(OpaqueTargetFact::function_target)
            }
        }
    }
}

/// Optional stable identity retained for an otherwise opaque boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "target")]
pub enum OpaqueTargetFact {
    Trait(FunctionTargetFact),
    Function(FunctionTargetFact),
}

impl OpaqueTargetFact {
    fn function_target(&self) -> &FunctionTargetFact {
        match self {
            Self::Trait(target) | Self::Function(target) => target,
        }
    }
}

/// Stable callee metadata sufficient for policy interpretation without a body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FunctionTargetFact {
    pub function: FunctionId,
    pub display_path: String,
    pub attributes: FunctionAttributesFact,
    pub contracts: FunctionContractsFact,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FunctionContractsFact {
    pub effects: Vec<EffectContractFact>,
}

impl FunctionContractsFact {
    #[must_use]
    pub fn get(&self, effect: &EffectKey) -> Option<&ContractFact> {
        self.effects
            .iter()
            .find(|candidate| &candidate.effect == effect)
            .map(|candidate| &candidate.contract)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EffectContractFact {
    pub effect: EffectKey,
    pub contract: ContractFact,
}

/// Raw documented contract, before any requirement satisfaction is interpreted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ContractFact {
    pub source_range: Option<SourceRangeFact>,
    pub requirements: Vec<ContractRequirementFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ContractRequirementFact {
    pub name: String,
    pub condition: String,
    pub structural_path: Vec<usize>,
    pub source_range: Option<SourceRangeFact>,
}

/// One raw effect site in a function body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EffectFact {
    /// Final-callsite effect and immediate-statement anchors, in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marker_anchor_ranges: Vec<SourceRangeFact>,
    pub id: EffectId,
    /// Stable identity of the registered effect which emitted this fact.
    pub effect: EffectKey,
    /// Optional source-level group shared by related effect operations.
    pub effect_group: Option<EffectGroupId>,
    /// Preferred presentation location, normally the outermost macro
    /// invocation when the effect was expanded from a macro.
    pub source_range: Option<SourceRangeFact>,
    /// The semantic effect location after macro expansion.
    pub expanded_range: Option<SourceRangeFact>,
    /// Ordered outermost-to-innermost macro expansions that produced the
    /// semantic effect.
    pub macro_expansions: Vec<MacroExpansionFact>,
    /// Stable, effect-local name of this concrete operation.
    pub kind: EffectKind,
}

/// Owned effect name persisted across compiler processes and crates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EffectKey(String);

impl EffectKey {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Stable name of one operation kind within an effect domain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EffectKind(String);

impl EffectKind {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One source marker and the fact it was associated with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AnnotationFact {
    /// Number of nonempty justification headers for this effect.
    pub justification_count: usize,
    pub id: MarkerId,
    /// Identity of one logical marker occurrence. A marker in a macro
    /// definition has a distinct identity for each expansion, while the same
    /// occurrence projected into generic and concrete bodies shares it.
    pub identity: String,
    pub kind: AnnotationFactKind,
    pub source_range: Option<SourceRangeFact>,
    pub target: AnnotationTargetFact,
    pub applicable_probing: Vec<AnnotationProbingFact>,
    pub satisfactions: Vec<AnnotationSatisfactionFact>,
    pub requirements: Vec<ContractRequirementFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AnnotationFactKind {
    pub effect: EffectKey,
    pub role: AnnotationRole,
}

impl AnnotationFactKind {
    #[must_use]
    pub const fn new(effect: EffectKey, role: AnnotationRole) -> Self {
        Self { effect, role }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnnotationRole {
    Contract,
    Justification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "target")]
pub enum AnnotationTargetFact {
    Function(FunctionId),
    Call(CallId),
    Effect(EffectId),
}

/// Marker-probing strategies in which an extracted association applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnnotationProbingFact {
    SourceCallsite,
    MacroDefinitionFirst,
}

/// Normalized three-state source evidence exposed to policy consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MarkerEvidenceState {
    Present,
    VerifiedAbsent,
    Unverified(UnverifiedMarkerProbeReason),
}

/// Why source inspection could not establish marker presence or absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnverifiedMarkerProbeReason {
    NoUsableSourceSpan,
    SourceUnavailable,
}

impl UnverifiedMarkerProbeReason {
    /// Conservatively combines observations for one logical probe key.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        if matches!(self, Self::SourceUnavailable) || matches!(other, Self::SourceUnavailable) {
            Self::SourceUnavailable
        } else {
            Self::NoUsableSourceSpan
        }
    }
}

impl MarkerEvidenceState {
    #[must_use]
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Present, _) | (_, Self::Present) => Self::Present,
            (Self::Unverified(left), Self::Unverified(right)) => {
                Self::Unverified(left.merge(right))
            }
            (unverified @ Self::Unverified(_), Self::VerifiedAbsent)
            | (Self::VerifiedAbsent, unverified @ Self::Unverified(_)) => unverified,
            (Self::VerifiedAbsent, Self::VerifiedAbsent) => Self::VerifiedAbsent,
        }
    }
}

/// One source marker lookup that could not prove presence or absence.
///
/// This is deliberately sparse: successful markers live in [`AnnotationFact`]
/// and verified absence is inferred when neither kind of record exists.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct UnverifiedMarkerProbeFact {
    pub kind: AnnotationFactKind,
    pub target: AnnotationTargetFact,
    pub probing: AnnotationProbingFact,
    pub reason: UnverifiedMarkerProbeReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AnnotationSatisfactionFact {
    pub requirement: Option<String>,
    pub reason: String,
    pub structural_path: Option<Vec<usize>>,
}

fn canonicalize_attributes(attributes: &mut FunctionAttributesFact) {
    sort_and_deduplicate(&mut attributes.namespace_candidates);
}

fn canonicalize_call_target(target: &mut CallTargetFact) {
    match target {
        CallTargetFact::Function(target) => canonicalize_function_target(target),
        CallTargetFact::OpaqueBoundary {
            target: Some(target),
            ..
        } => match target {
            OpaqueTargetFact::Trait(target) | OpaqueTargetFact::Function(target) => {
                canonicalize_function_target(target);
            }
        },
        CallTargetFact::OpaqueBoundary { target: None, .. } => {}
    }
}

fn canonicalize_function_target(target: &mut FunctionTargetFact) {
    canonicalize_attributes(&mut target.attributes);
}

fn sort_and_deduplicate<T: Ord>(values: &mut Vec<T>) {
    values.sort();
    values.dedup();
}

#[must_use]
pub fn is_portable_source_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', ':'])
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def_hash(value: &str) -> StableDefPathHash {
        serde_json::from_str(&format!("\"{value}\"")).expect("valid definition hash")
    }

    fn instance_hash(value: &str) -> StableInstanceHash {
        serde_json::from_str(&format!("\"{value}\"")).expect("valid instance hash")
    }

    fn source_file() -> SourceFileFact {
        SourceFileFact {
            id: SourceFileId::new("source-1"),
            filename: String::from("src/lib.rs"),
            logical_path: Some(String::from("src/lib.rs")),
            content_hash: String::from("sha256:0123456789abcdef"),
            byte_len: 256,
        }
    }

    fn range(start: u64, end: u64) -> SourceRangeFact {
        SourceRangeFact {
            file: SourceFileId::new("source-1"),
            byte_start: start,
            byte_end: end,
        }
    }

    #[test]
    fn macro_expansion_value_equality_includes_its_display_path() {
        let first = MacroExpansionFact {
            macro_def: def_hash("00000000000000010000000000000002"),
            display_path: String::from("core::ub_checks::assert_unsafe_precondition"),
            source_range: Some(range(10, 20)),
        };
        let mut second = first.clone();
        second.display_path = String::from("polluted::visible::alias");

        assert_ne!(first, second);
        assert!(same_macro_provenance(&[first], &[second]));
    }

    fn attributes() -> FunctionAttributesFact {
        FunctionAttributesFact {
            is_unsafe: false,
            is_exported: true,
            has_rust_body: true,
            is_foreign: false,
            namespace_candidates: vec![
                String::from("sample::root"),
                String::from("sample"),
                String::from("sample::root"),
            ],
        }
    }

    fn empty_body(function: FunctionId, display_path: &str) -> FunctionFact {
        FunctionFact {
            function,
            provenance: FunctionFactProvenance::DefiningArtifact,
            is_fn_ptr_shim: false,
            display_path: display_path.to_owned(),
            attributes: attributes(),
            contract_declaration: None,
            source_range: None,
            calls: Vec::new(),
            effects: Vec::new(),
            markers: Vec::new(),
            unverified_marker_probes: Vec::new(),
        }
    }

    #[test]
    fn effect_facts_accept_plugin_defined_effect_and_kind_names() {
        let function = FunctionId::generic(def_hash("00000000000000010000000000000002"));
        let mut body = empty_body(function, "sample::plugin_effect");
        body.effects.push(EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(0),
            effect: EffectKey::new("example.com/network"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("blocking-read"),
        });
        body.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("network-marker"),
            kind: AnnotationFactKind::new(
                EffectKey::new("example.com/network"),
                AnnotationRole::Justification,
            ),
            source_range: None,
            target: AnnotationTargetFact::Effect(EffectId::new(0)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: vec![AnnotationSatisfactionFact {
                requirement: None,
                reason: String::from("request is bounded"),
                structural_path: None,
            }],
            requirements: Vec::new(),
        });

        let artifact = ArtifactFacts::new(vec![body], Vec::new());
        let encoded = serde_json::to_string(&artifact).expect("serialize plugin effect");
        let decoded: ArtifactFacts =
            serde_json::from_str(&encoded).expect("deserialize plugin effect");

        let effect = &decoded.functions[0].effects[0];
        assert_eq!(effect.effect.as_str(), "example.com/network");
        assert_eq!(effect.kind.as_str(), "blocking-read");
        assert_eq!(
            decoded.functions[0].markers[0].kind.effect.as_str(),
            "example.com/network"
        );
    }

    #[test]
    fn namespace_candidates_union_every_occurrence_of_a_stable_definition() {
        let shared = FunctionId::generic(def_hash("00000000000000010000000000000002"));
        let root = FunctionId::generic(def_hash("00000000000000030000000000000004"));
        let target = |alias: &str| FunctionTargetFact {
            function: shared,
            display_path: alias.to_owned(),
            attributes: FunctionAttributesFact {
                namespace_candidates: vec![alias.to_owned()],
                ..attributes()
            },
            contracts: FunctionContractsFact::default(),
        };
        let mut shared_body = empty_body(shared, "body::alias");
        shared_body.attributes.namespace_candidates = vec![String::from("body::alias")];
        let mut root_body = empty_body(root, "sample::root");
        root_body.contract_declaration = Some(target("contract::alias"));
        root_body.calls.push(CallFact {
            marker_anchor_ranges: Vec::new(),
            callback_boundary: None,
            callable_arguments: Vec::new(),
            id: CallId::new(0),
            call_site: CallSiteId::new(0),
            kind: CallKindFact::DirectCall,
            effect_group: Some(EffectGroupId::new(0)),
            invocation_effects: Vec::new(),
            suppressed_by_compiler_context: false,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            callee_range: None,
            indirect_kind: None,
            declaration_target: Some(target("declaration::alias")),
            target: CallTargetFact::Function(target("call::alias")),
        });
        let artifact = ArtifactFacts::new(vec![root_body, shared_body], Vec::new());

        assert_eq!(
            artifact.definition_namespace_index().candidates(shared),
            [
                String::from("body::alias"),
                String::from("call::alias"),
                String::from("contract::alias"),
                String::from("declaration::alias"),
            ]
        );
    }

    fn compiler_assert_effect(id: u32) -> EffectFact {
        EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(id),
            effect: EffectKey::new("panic"),
            effect_group: None,
            source_range: None,
            expanded_range: None,
            macro_expansions: Vec::new(),
            kind: EffectKind::new("bounds-check"),
        }
    }

    fn direct_call(id: u32, group: u32, source_range: SourceRangeFact) -> CallFact {
        CallFact {
            marker_anchor_ranges: Vec::new(),
            callback_boundary: None,
            callable_arguments: Vec::new(),
            id: CallId::new(id),
            call_site: CallSiteId::new(id),
            kind: CallKindFact::DirectCall,
            effect_group: Some(EffectGroupId::new(group)),
            invocation_effects: Vec::new(),
            suppressed_by_compiler_context: false,
            source_range: Some(source_range.clone()),
            expanded_range: Some(source_range.clone()),
            macro_expansions: Vec::new(),
            callee_range: Some(source_range),
            indirect_kind: None,
            declaration_target: None,
            target: CallTargetFact::OpaqueBoundary {
                description: String::from("unresolved test call"),
                target: None,
            },
        }
    }

    fn source_less_call(id: u32, group: u32) -> CallFact {
        let mut call = direct_call(id, group, range(0, 1));
        call.source_range = None;
        call.expanded_range = None;
        call.callee_range = None;
        call
    }

    fn source_less_macro_expansion() -> MacroExpansionFact {
        MacroExpansionFact {
            macro_def: def_hash("00000000000000410000000000000042"),
            display_path: String::from("dependency::source_less_macro"),
            source_range: None,
        }
    }

    fn unsafe_effect(id: u32, group: u32, source_range: SourceRangeFact) -> EffectFact {
        EffectFact {
            marker_anchor_ranges: Vec::new(),
            id: EffectId::new(id),
            effect: EffectKey::new("safety"),
            effect_group: Some(EffectGroupId::new(group)),
            source_range: Some(source_range.clone()),
            expanded_range: Some(source_range),
            macro_expansions: Vec::new(),
            kind: EffectKind::new("raw-pointer-dereference"),
        }
    }

    fn source_less_unsafe_effect(id: u32, group: u32) -> EffectFact {
        let mut effect = unsafe_effect(id, group, range(0, 1));
        effect.source_range = None;
        effect.expanded_range = None;
        effect
    }

    fn marker_probe_body(function: FunctionId, display_path: &str) -> FunctionFact {
        let mut body = empty_body(function, display_path);
        body.effects = vec![compiler_assert_effect(0), compiler_assert_effect(1)];
        body.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("panic-marker"),
            kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                crate::artifact::AnnotationRole::Justification,
            ),
            source_range: None,
            target: AnnotationTargetFact::Effect(EffectId::new(0)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: vec![AnnotationSatisfactionFact {
                requirement: None,
                reason: String::from("checked immediately above"),
                structural_path: None,
            }],
            requirements: Vec::new(),
        });
        body.unverified_marker_probes
            .push(UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Effect(EffectId::new(0)),
                probing: AnnotationProbingFact::MacroDefinitionFirst,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            });
        body
    }

    #[test]
    fn marker_evidence_is_three_way_while_the_serialized_gap_facts_stay_sparse() {
        let function = FunctionId::generic(def_hash("00000000000000210000000000000022"));
        let artifact = ArtifactFacts::new(
            vec![marker_probe_body(function, "sample::probe")],
            Vec::new(),
        );
        let body = artifact.function_body(function).expect("probe body");

        assert_eq!(
            body.marker_evidence_state(
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Present)
        );
        assert_eq!(
            body.marker_evidence_state(
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(0)),
                AnnotationProbingFact::MacroDefinitionFirst,
            ),
            Some(MarkerEvidenceState::Unverified(
                UnverifiedMarkerProbeReason::SourceUnavailable
            ))
        );
        assert_eq!(
            body.marker_evidence_state(
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(1)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::VerifiedAbsent)
        );
        assert_eq!(
            body.marker_evidence_state(
                crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(1)),
                AnnotationProbingFact::SourceCallsite,
            ),
            None,
            "a compiler assertion is not a safety-effect marker probe key"
        );

        let encoded = serde_json::to_string(&artifact).expect("serialize marker probe facts");
        assert_eq!(encoded.matches("unverified-marker-probes").count(), 1);
        assert!(encoded.contains("\"reason\":\"source-unavailable\""));
        let decoded: ArtifactFacts =
            serde_json::from_str(&encoded).expect("deserialize marker probe facts");
        assert_eq!(decoded, artifact);
    }

    #[test]
    fn source_marker_evidence_prefers_the_defining_body_over_a_consumer_overlay() {
        let definition = def_hash("00000000000000210000000000000022");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000230000000000000024"),
        );
        let mut defining = marker_probe_body(generic, "dependency::generic");
        defining.effects[0].source_range = Some(range(10, 20));
        defining.effects[0].expanded_range = Some(range(10, 20));
        defining.effects[1].source_range = Some(range(30, 40));
        defining.effects[1].expanded_range = Some(range(30, 40));
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        let mut overlay_effect = compiler_assert_effect(0);
        overlay_effect.source_range = Some(range(10, 20));
        overlay_effect.expanded_range = Some(range(10, 20));
        overlay.effects.push(overlay_effect);
        overlay
            .unverified_marker_probes
            .push(UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Effect(EffectId::new(0)),
                probing: AnnotationProbingFact::SourceCallsite,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            });
        let artifact = ArtifactFacts::new(vec![defining, overlay], vec![source_file()]);

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Present)
        );
    }

    #[test]
    fn source_marker_evidence_falls_back_when_the_defining_body_has_no_matching_key() {
        let definition = def_hash("00000000000000250000000000000026");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000270000000000000028"),
        );
        let defining = empty_body(generic, "dependency::generic");
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        overlay.effects.push(compiler_assert_effect(0));
        overlay
            .unverified_marker_probes
            .push(UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Effect(EffectId::new(0)),
                probing: AnnotationProbingFact::SourceCallsite,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            });
        let artifact =
            ArtifactFacts::new(vec![defining, overlay], Vec::new());

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Unverified(
                UnverifiedMarkerProbeReason::SourceUnavailable
            ))
        );
    }

    #[test]
    fn source_call_marker_evidence_projects_overlay_ids_to_the_defining_site() {
        let definition = def_hash("00000000000000290000000000000030");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000310000000000000032"),
        );
        let mut defining = empty_body(generic, "dependency::generic");
        defining.calls = vec![
            direct_call(0, 0, range(10, 20)),
            direct_call(1, 1, range(30, 40)),
            direct_call(2, 2, range(30, 40)),
            direct_call(3, 3, range(30, 40)),
        ];
        defining.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("panic-call-marker"),
            kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                crate::artifact::AnnotationRole::Justification,
            ),
            source_range: Some(range(30, 40)),
            target: AnnotationTargetFact::Call(CallId::new(1)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: Vec::new(),
            requirements: Vec::new(),
        });
        defining.unverified_marker_probes.extend([
            UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Call(CallId::new(1)),
                probing: AnnotationProbingFact::MacroDefinitionFirst,
                reason: UnverifiedMarkerProbeReason::NoUsableSourceSpan,
            },
            UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Call(CallId::new(2)),
                probing: AnnotationProbingFact::MacroDefinitionFirst,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            },
        ]);
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        overlay.calls.push(direct_call(0, 0, range(30, 40)));
        let artifact = ArtifactFacts::new(vec![defining, overlay], vec![source_file()]);

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Call(CallId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Present)
        );
        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Call(CallId::new(0)),
                AnnotationProbingFact::MacroDefinitionFirst,
            ),
            Some(MarkerEvidenceState::Unverified(
                UnverifiedMarkerProbeReason::SourceUnavailable
            ))
        );
    }

    #[test]
    fn source_less_calls_do_not_cross_project_marker_evidence() {
        let definition = def_hash("00000000000000370000000000000038");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000390000000000000040"),
        );
        let mut defining = empty_body(generic, "dependency::generic");
        defining.calls = vec![source_less_call(0, 0), source_less_call(1, 1)];
        defining.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("unmappable-panic-call-marker"),
            kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                crate::artifact::AnnotationRole::Justification,
            ),
            source_range: None,
            target: AnnotationTargetFact::Call(CallId::new(1)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: Vec::new(),
            requirements: Vec::new(),
        });
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        overlay.calls.push(source_less_call(0, 0));
        overlay
            .unverified_marker_probes
            .push(UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Call(CallId::new(0)),
                probing: AnnotationProbingFact::SourceCallsite,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            });
        let artifact = ArtifactFacts::new(vec![defining, overlay], Vec::new());

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Call(CallId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Unverified(
                UnverifiedMarkerProbeReason::SourceUnavailable
            ))
        );
    }

    #[test]
    fn source_less_macro_calls_do_not_cross_project_marker_evidence() {
        let definition = def_hash("00000000000000430000000000000044");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000450000000000000046"),
        );
        let mut defining = empty_body(generic, "dependency::generic");
        defining.calls = vec![source_less_call(0, 0), source_less_call(1, 1)];
        for call in &mut defining.calls {
            call.macro_expansions.push(source_less_macro_expansion());
        }
        defining.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("unmappable-macro-call-marker"),
            kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                crate::artifact::AnnotationRole::Justification,
            ),
            source_range: None,
            target: AnnotationTargetFact::Call(CallId::new(1)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: Vec::new(),
            requirements: Vec::new(),
        });
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        let mut overlay_call = source_less_call(0, 0);
        overlay_call
            .macro_expansions
            .push(source_less_macro_expansion());
        overlay.calls.push(overlay_call);
        overlay
            .unverified_marker_probes
            .push(UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Call(CallId::new(0)),
                probing: AnnotationProbingFact::SourceCallsite,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            });
        let artifact = ArtifactFacts::new(vec![defining, overlay], Vec::new());

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Call(CallId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Unverified(
                UnverifiedMarkerProbeReason::SourceUnavailable
            ))
        );
    }

    #[test]
    fn source_effect_marker_evidence_projects_overlay_ids_to_the_defining_site() {
        let definition = def_hash("00000000000000330000000000000034");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000350000000000000036"),
        );
        let mut defining = empty_body(generic, "dependency::generic");
        defining.effects = vec![
            unsafe_effect(0, 0, range(50, 60)),
            unsafe_effect(1, 1, range(70, 80)),
        ];
        defining.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("safety-effect-marker"),
            kind: crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                crate::artifact::AnnotationRole::Justification,
            ),
            source_range: Some(range(70, 80)),
            target: AnnotationTargetFact::Effect(EffectId::new(1)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: Vec::new(),
            requirements: Vec::new(),
        });
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        overlay.effects.push(unsafe_effect(0, 99, range(70, 80)));
        let artifact = ArtifactFacts::new(vec![defining, overlay], vec![source_file()]);

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Present)
        );
    }

    #[test]
    fn source_less_macro_effects_do_not_cross_project_marker_evidence() {
        let definition = def_hash("00000000000000470000000000000048");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000490000000000000050"),
        );
        let mut defining = empty_body(generic, "dependency::generic");
        let mut defining_effect = source_less_unsafe_effect(1, 1);
        defining_effect
            .macro_expansions
            .push(source_less_macro_expansion());
        defining.effects.push(defining_effect);
        defining.markers.push(AnnotationFact {
            justification_count: 1,
            id: MarkerId::new(0),
            identity: String::from("unmappable-macro-effect-marker"),
            kind: crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                crate::artifact::AnnotationRole::Justification,
            ),
            source_range: None,
            target: AnnotationTargetFact::Effect(EffectId::new(1)),
            applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
            satisfactions: Vec::new(),
            requirements: Vec::new(),
        });
        let mut overlay = empty_body(exact, "dependency::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        let mut overlay_effect = source_less_unsafe_effect(0, 1);
        overlay_effect
            .macro_expansions
            .push(source_less_macro_expansion());
        overlay.effects.push(overlay_effect);
        overlay
            .unverified_marker_probes
            .push(UnverifiedMarkerProbeFact {
                kind: crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                    crate::artifact::AnnotationRole::Justification,
                ),
                target: AnnotationTargetFact::Effect(EffectId::new(0)),
                probing: AnnotationProbingFact::SourceCallsite,
                reason: UnverifiedMarkerProbeReason::SourceUnavailable,
            });
        let artifact = ArtifactFacts::new(vec![defining, overlay], Vec::new());

        assert_eq!(
            artifact.source_marker_evidence_state(
                exact,
                crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                    crate::artifact::AnnotationRole::Justification
                ),
                AnnotationTargetFact::Effect(EffectId::new(0)),
                AnnotationProbingFact::SourceCallsite,
            ),
            Some(MarkerEvidenceState::Unverified(
                UnverifiedMarkerProbeReason::SourceUnavailable
            ))
        );
    }

    #[test]
    fn function_lookup_prefers_an_exact_consumer_overlay_and_falls_back_to_its_definition() {
        let definition = def_hash("00000000000000010000000000000002");
        let generic = FunctionId::generic(definition);
        let exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000030000000000000004"),
        );
        let missing_exact = FunctionId::exact(
            definition,
            instance_hash("00000000000000050000000000000006"),
        );
        let mut overlay = empty_body(exact, "sample::generic::<Local>");
        overlay.provenance = FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: 1,
        };
        let artifact = ArtifactFacts::new(
            vec![empty_body(generic, "sample::generic"), overlay],
            Vec::new(),
        );

        assert_eq!(
            artifact
                .function_body(exact)
                .expect("exact consumer overlay")
                .function,
            exact
        );
        assert_eq!(
            artifact
                .function_body(missing_exact)
                .expect("generic fallback")
                .function,
            generic
        );
        assert_eq!(
            artifact
                .defining_function_body(exact)
                .expect("generic defining body")
                .function,
            generic
        );
    }

    #[test]
    fn defining_function_lookup_keeps_an_exact_definition_without_a_generic_body() {
        let exact = FunctionId::exact(
            def_hash("00000000000000010000000000000002"),
            instance_hash("00000000000000030000000000000004"),
        );
        let missing = FunctionId::generic(def_hash("00000000000000050000000000000006"));
        let artifact = ArtifactFacts::new(vec![empty_body(exact, "sample::closure")], Vec::new());

        assert_eq!(
            artifact
                .defining_function_body(exact)
                .expect("exact defining body")
                .function,
            exact
        );
        assert!(artifact.function_body(missing).is_none());
        assert!(artifact.defining_function_body(missing).is_none());
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one complete facts fixture makes cross-field round-trip coverage explicit"
    )]
    fn json_round_trip_preserves_raw_analysis_facts_and_ranges() {
        let root = FunctionId::generic(def_hash("00000000000000010000000000000002"));
        let callee = FunctionId::exact(
            def_hash("00000000000000030000000000000004"),
            instance_hash("00000000000000050000000000000006"),
        );
        let callee_target = FunctionTargetFact {
            function: callee,
            display_path: String::from("dependency::callee::<u8>"),
            attributes: FunctionAttributesFact {
                is_unsafe: true,
                is_exported: false,
                has_rust_body: true,
                is_foreign: false,
                namespace_candidates: vec![
                    String::from("dependency::callee"),
                    String::from("dependency"),
                ],
            },
            contracts: FunctionContractsFact {
                effects: vec![EffectContractFact {
                    effect: EffectKey::new("panic"),
                    contract: ContractFact {
                        source_range: Some(range(160, 180)),
                        requirements: vec![ContractRequirementFact {
                            name: String::from("input-valid"),
                            condition: String::from("the input is valid"),
                            structural_path: vec![0],
                            source_range: Some(range(165, 178)),
                        }],
                    },
                }],
            },
        };
        let declaration_target = FunctionTargetFact {
            function: FunctionId::generic(def_hash("00000000000000110000000000000012")),
            display_path: String::from("dependency::Action::call"),
            attributes: FunctionAttributesFact {
                is_unsafe: true,
                is_exported: true,
                has_rust_body: false,
                is_foreign: false,
                namespace_candidates: vec![
                    String::from("dependency::Action::call"),
                    String::from("dependency"),
                ],
            },
            contracts: FunctionContractsFact {
                effects: vec![EffectContractFact {
                    effect: EffectKey::new("safety"),
                    contract: ContractFact {
                        source_range: Some(range(181, 200)),
                        requirements: vec![ContractRequirementFact {
                            name: String::from("source-valid"),
                            condition: String::from("the source-level precondition holds"),
                            structural_path: vec![0],
                            source_range: Some(range(185, 198)),
                        }],
                    },
                }],
            },
        };
        let root_contract_requirement = ContractRequirementFact {
            name: String::from("capacity"),
            condition: String::from("the buffer has capacity"),
            structural_path: vec![0],
            source_range: Some(range(8, 24)),
        };
        let body = FunctionFact {
            function: root,
            provenance: FunctionFactProvenance::DefiningArtifact,
            is_fn_ptr_shim: false,
            display_path: String::from("sample::root"),
            attributes: attributes(),
            contract_declaration: Some(declaration_target.clone()),
            source_range: Some(range(0, 220)),
            calls: vec![CallFact {
                marker_anchor_ranges: Vec::new(),
                callback_boundary: None,
                callable_arguments: Vec::new(),
                id: CallId::new(4),
                call_site: CallSiteId::new(4),
                kind: CallKindFact::DirectCall,
                effect_group: Some(EffectGroupId::new(6)),
                invocation_effects: Vec::new(),
                suppressed_by_compiler_context: true,
                source_range: Some(range(40, 50)),
                expanded_range: Some(range(80, 105)),
                macro_expansions: vec![
                    MacroExpansionFact {
                        macro_def: def_hash("00000000000000070000000000000008"),
                        display_path: String::from("sample::outer_macro"),
                        source_range: Some(range(40, 50)),
                    },
                    MacroExpansionFact {
                        macro_def: def_hash("0000000000000009000000000000000a"),
                        display_path: String::from("sample::inner_macro"),
                        source_range: Some(range(60, 70)),
                    },
                ],
                callee_range: Some(range(80, 90)),
                indirect_kind: None,
                declaration_target: Some(declaration_target),
                target: CallTargetFact::Function(callee_target),
            }],
            effects: vec![
                EffectFact {
                    marker_anchor_ranges: Vec::new(),
                    id: EffectId::new(9),
                    effect: EffectKey::new("safety"),
                    effect_group: Some(EffectGroupId::new(6)),
                    source_range: Some(range(110, 115)),
                    expanded_range: Some(range(120, 130)),
                    macro_expansions: vec![MacroExpansionFact {
                        macro_def: def_hash("000000000000000b000000000000000c"),
                        display_path: String::from("sample::unsafe_macro"),
                        source_range: Some(range(110, 115)),
                    }],
                    kind: EffectKind::new("raw-pointer-dereference"),
                },
                EffectFact {
                    marker_anchor_ranges: Vec::new(),
                    id: EffectId::new(2),
                    effect: EffectKey::new("panic"),
                    effect_group: None,
                    source_range: Some(range(108, 118)),
                    expanded_range: Some(range(108, 118)),
                    macro_expansions: Vec::new(),
                    kind: EffectKind::new("bounds-check"),
                },
            ],
            markers: vec![
                AnnotationFact {
                    justification_count: 1,
                    id: MarkerId::new(8),
                    identity: String::from("safety-marker"),
                    kind: crate::effects::annotation_kind::<crate::effects::safety::Safety>(
                        crate::artifact::AnnotationRole::Justification,
                    ),
                    source_range: Some(range(106, 108)),
                    target: AnnotationTargetFact::Effect(EffectId::new(9)),
                    applicable_probing: vec![
                        AnnotationProbingFact::SourceCallsite,
                        AnnotationProbingFact::MacroDefinitionFirst,
                    ],
                    satisfactions: vec![AnnotationSatisfactionFact {
                        requirement: None,
                        reason: String::from("the pointer was validated"),
                        structural_path: None,
                    }],
                    requirements: Vec::new(),
                },
                AnnotationFact {
                    justification_count: 1,
                    id: MarkerId::new(1),
                    identity: String::from("panic-contract"),
                    kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                        crate::artifact::AnnotationRole::Contract,
                    ),
                    source_range: Some(range(0, 30)),
                    target: AnnotationTargetFact::Function(root),
                    applicable_probing: vec![
                        AnnotationProbingFact::MacroDefinitionFirst,
                        AnnotationProbingFact::SourceCallsite,
                        AnnotationProbingFact::MacroDefinitionFirst,
                    ],
                    satisfactions: Vec::new(),
                    requirements: vec![root_contract_requirement],
                },
                AnnotationFact {
                    justification_count: 1,
                    id: MarkerId::new(3),
                    identity: String::from("panic-marker"),
                    kind: crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                        crate::artifact::AnnotationRole::Justification,
                    ),
                    source_range: Some(range(70, 79)),
                    target: AnnotationTargetFact::Call(CallId::new(4)),
                    applicable_probing: vec![AnnotationProbingFact::SourceCallsite],
                    satisfactions: vec![AnnotationSatisfactionFact {
                        requirement: Some(String::from("input-valid")),
                        reason: String::from("validated immediately above"),
                        structural_path: Some(vec![0]),
                    }],
                    requirements: Vec::new(),
                },
            ],
            unverified_marker_probes: Vec::new(),
        };

        let artifact =
            ArtifactFacts::new(vec![body], vec![source_file()]);
        let encoded = serde_json::to_string_pretty(&artifact).expect("serialize artifact facts");
        let decoded: ArtifactFacts =
            serde_json::from_str(&encoded).expect("deserialize artifact facts");

        assert_eq!(decoded, artifact);
        assert_eq!(
            decoded.functions[0].attributes.namespace_candidates,
            ["sample", "sample::root"]
        );
        assert!(decoded.functions[0].calls[0].suppressed_by_compiler_context);
        assert_eq!(
            decoded.functions[0].calls[0].effect_group,
            Some(EffectGroupId::new(6))
        );
        let declaration_target = decoded.functions[0].calls[0]
            .declaration_target
            .as_ref()
            .expect("round trip preserves the source-level callee");
        assert_eq!(
            declaration_target.function,
            FunctionId::generic(def_hash("00000000000000110000000000000012"))
        );
        assert_eq!(
            declaration_target.attributes.namespace_candidates,
            ["dependency", "dependency::Action::call"]
        );
        assert_eq!(
            declaration_target
                .contracts
                .get(&EffectKey::new("safety"))
                .expect("source safety contract")
                .requirements[0]
                .name,
            "source-valid"
        );
        assert_eq!(
            decoded.functions[0].markers[0].applicable_probing,
            [
                AnnotationProbingFact::SourceCallsite,
                AnnotationProbingFact::MacroDefinitionFirst
            ]
        );
        assert_eq!(
            decoded.functions[0].effects[0].expanded_range,
            Some(range(108, 118))
        );
        assert_eq!(
            decoded.functions[0].calls[0]
                .macro_expansions
                .iter()
                .map(|frame| frame.display_path.as_str())
                .collect::<Vec<_>>(),
            ["sample::outer_macro", "sample::inner_macro"]
        );
        assert_eq!(
            decoded.functions[0].effects[1].source_range,
            Some(range(110, 115))
        );
        assert_eq!(
            decoded.functions[0].effects[1].effect_group,
            Some(EffectGroupId::new(6))
        );
        assert_eq!(
            decoded.functions[0].markers[2].source_range,
            Some(range(106, 108))
        );
    }

    #[test]
    fn every_persisted_edge_kind_round_trips() {
        let kinds = [
            CallKindFact::ModeledCall,
            CallKindFact::DirectCall,
            CallKindFact::TailCall,
            CallKindFact::Drop,
            CallKindFact::DropInPlace,
            CallKindFact::MacroExpansion,
            CallKindFact::ConstBody,
            CallKindFact::Assert,
            CallKindFact::IndirectCall,
        ];

        let encoded = serde_json::to_string(&kinds).expect("serialize edge kinds");
        let decoded: Vec<CallKindFact> =
            serde_json::from_str(&encoded).expect("deserialize edge kinds");

        assert_eq!(decoded, kinds);
    }

    #[test]
    fn definition_sources_are_canonicalized_and_round_trip() {
        let first = def_hash("00000000000000010000000000000002");
        let second = def_hash("00000000000000010000000000000003");
        let artifact = ArtifactFacts::with_definitions(
            Vec::new(),
            vec![source_file()],
            vec![
                DefinitionSourceFact {
                    definition: second,
                    display_path: String::from("sample::second"),
                    source_range: range(80, 120),
                    start_line: 8,
                },
                DefinitionSourceFact {
                    definition: first,
                    display_path: String::from("sample::first"),
                    source_range: range(10, 30),
                    start_line: 2,
                },
            ],
        );

        assert_eq!(
            artifact
                .definitions
                .iter()
                .map(|source| source.definition)
                .collect::<Vec<_>>(),
            [first, second]
        );
        let encoded = serde_json::to_string(&artifact).expect("serialize definition sources");
        let decoded: ArtifactFacts =
            serde_json::from_str(&encoded).expect("deserialize definition sources");
        assert_eq!(decoded, artifact);
    }

    #[test]
    fn current_artifact_facts_require_definition_sources() {
        serde_json::from_str::<ArtifactFacts>(r#"{"functions":[],"source-files":[]}"#)
            .expect_err("current cache requires explicit definition provenance");
    }
}
