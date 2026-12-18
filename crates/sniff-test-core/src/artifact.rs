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
    /// Builds facts from collections already in their serialized order:
    /// functions, source files and definitions sorted by identity, and each
    /// body's calls, effects and markers by id.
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
        Self {
            functions,
            source_files,
            definitions,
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

/// Candidate transparent bodies. The invocation graph verifies each body
/// and its contract surface before folding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallableAdapter {
    FunctionPointerShim,
    Receiver,
}

/// Complete extracted body facts for one function identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FunctionFact {
    pub function: FunctionId,
    /// Why this artifact owns the serialized body facts.
    pub provenance: FunctionFactProvenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callable_adapter: Option<CallableAdapter>,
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallbackBoundary {
    ClosureOwner(StableDefPathHash),
    Parameter(CallableParameter),
    Unknown,
}

/// Generic indices and zero-based MIR argument positions are separate namespaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallableParameter {
    Generic(u32),
    Value(u32),
    Projected(u32, Vec<CallableField>),
}

/// Closure identity keeps captures from unrelated dynamic dispatch targets distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CallableField {
    Field(u32),
    Capture(StableDefPathHash, u32),
}

impl CallableParameter {
    pub(crate) fn value(index: u32, fields: Vec<CallableField>) -> Self {
        if fields.is_empty() {
            Self::Value(index)
        } else {
            Self::Projected(index, fields)
        }
    }

    fn parts(&self) -> Option<(u32, &[CallableField])> {
        match self {
            Self::Value(i) => Some((*i, &[])),
            Self::Projected(i, fields) => Some((*i, fields)),
            Self::Generic(_) => None,
        }
    }

    pub(crate) fn resolve(&self, bindings: &[CallableArgument]) -> Option<CallableOrigin> {
        if let Some(arg) = bindings.iter().find(|arg| arg.callee_parameter == *self) {
            return Some(arg.origin.clone());
        }
        // An erased receiver hides its environment. Carry the capture path
        // through forwarding edges until the concrete closure is supplied.
        let (index, fields) = self.parts()?;
        let (prefix, origin) = bindings
            .iter()
            .filter_map(|arg| {
                let (i, path) = arg.callee_parameter.parts()?;
                (i == index && fields.starts_with(path)).then_some((path, &arg.origin))
            })
            .max_by_key(|(path, _)| path.len())?;
        let suffix = &fields[prefix.len()..];
        let CallableOrigin::Forwarded(param) = origin else {
            return None;
        };
        let (i, path) = param.parts()?;
        if !matches!(suffix.first(), Some(CallableField::Capture(..))) {
            return None;
        }
        // Recursive dynamic dispatch can prepend the same environment
        // indefinitely. Stop when the supplier would depend on that cycle.
        if path
            .iter()
            .any(|field| matches!(field, CallableField::Capture(..)) && suffix.contains(field))
        {
            return None;
        }
        Some(CallableOrigin::Forwarded(Self::Projected(
            i,
            [path, suffix].concat(),
        )))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallableOrigin {
    Local,
    Forwarded(CallableParameter),
}

/// A known callback binding. Missing bindings leave the origin unresolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallableArgument {
    pub callee_parameter: CallableParameter,
    pub origin: CallableOrigin,
}

/// One graph edge emitted while expanding a function body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CallFact {
    /// Final-callsite anchors in priority order: callee, call, immediate statement.
    /// These preserve source-local override lookup across cached dependencies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marker_anchor_ranges: Vec<SourceRangeFact>,
    /// Invocation of behavior supplied through a callable parameter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_boundary: Option<CallbackBoundary>,
    /// Generic and value arguments that select or forward a callable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callable_arguments: Vec<CallableArgument>,
    pub id: CallId,
    /// Artifact-local identity of one source call occurrence. Multiple lowered
    /// invocation edges can share this value.
    pub call_site: CallSiteId,
    pub kind: CallKindFact,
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
    /// Artifact-local identity of the source-level effect scope (or standalone
    /// call site) this invocation belongs to.
    pub effect_group: EffectGroupId,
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
        target: Option<FunctionTargetFact>,
    },
}

impl CallTargetFact {
    /// Returns the stable callable metadata carried by this target, if any.
    #[must_use]
    pub fn function_target(&self) -> Option<&FunctionTargetFact> {
        match self {
            Self::Function(target) => Some(target),
            Self::OpaqueBoundary { target, .. } => target.as_ref(),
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

#[must_use]
pub fn is_portable_source_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', ':'])
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."))
}
