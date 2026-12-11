//! Syntax-level annotation indexing.
//!
//! This module records what the source says and where it was associated. It
//! deliberately does not decide whether an annotation starts, terminates, or
//! suppresses an effect; the concrete effect implementations make those
//! decisions independently and may reuse the same [`AnnotationId`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::namespace::StableDefPathHash;

use crate::trace::InvocationId;

use crate::artifact::{
    AnnotationProbingFact, AnnotationRole, AnnotationSatisfactionFact, AnnotationTargetFact,
    ArtifactFacts, CallId, ContractFact, ContractRequirementFact, DefinitionNamespaceIndex,
    EffectId, EffectKey, FunctionId, FunctionTargetFact, SourceRangeFact,
};
use crate::compiler::invocations::InvocationGraph;
use crate::config::MarkerProbing;
use crate::contracts::{
    ContractDocOverrides, ContractDocSummary, contract_doc_summary_from_markdown,
};
use crate::effects::EffectMetadata;
use crate::source_overrides::ResolvedSourceContractOverride;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AnnotationId(usize);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionContractAnnotation {
    id: AnnotationId,
    owner: FunctionId,
    effect: EffectKey,
    source_range: Option<SourceRangeFact>,
    requirements: Vec<ContractRequirementFact>,
}

impl FunctionContractAnnotation {
    #[must_use]
    pub const fn id(&self) -> AnnotationId {
        self.id
    }

    #[must_use]
    pub const fn owner(&self) -> FunctionId {
        self.owner
    }

    #[must_use]
    pub const fn effect(&self) -> &EffectKey {
        &self.effect
    }

    #[must_use]
    pub fn requirements(&self) -> &[ContractRequirementFact] {
        &self.requirements
    }

    #[must_use]
    pub fn source_range(&self) -> Option<&SourceRangeFact> {
        self.source_range.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteCommentAnnotation {
    justification_count: usize,
    id: AnnotationId,
    effect: EffectKey,
    target: AnnotationTarget,
    source_range: Option<SourceRangeFact>,
    satisfactions: Vec<AnnotationSatisfactionFact>,
}

impl SiteCommentAnnotation {
    #[must_use]
    pub const fn justification_count(&self) -> usize {
        self.justification_count
    }

    #[must_use]
    pub const fn id(&self) -> AnnotationId {
        self.id
    }

    #[must_use]
    pub const fn effect(&self) -> &EffectKey {
        &self.effect
    }

    #[must_use]
    pub fn satisfactions(&self) -> &[AnnotationSatisfactionFact] {
        &self.satisfactions
    }

    #[must_use]
    pub fn source_range(&self) -> Option<&SourceRangeFact> {
        self.source_range.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnnotationTarget {
    Function(FunctionId),
    Invocation {
        invocation: InvocationId,
        call: CallId,
    },
    Effect {
        owner: FunctionId,
        effect: EffectId,
    },
}

/// A root view of workspace-owned contracts and root-owned site comments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnotationIndex {
    store: Arc<ContractStore>,
    body_contracts: ContractSelection,
    override_contracts: ContractSelection,
    excluded_global: BTreeSet<usize>,
    site_comments: Vec<SiteCommentAnnotation>,
    comments_by_target: BTreeMap<AnnotationTarget, BTreeMap<EffectKey, Vec<usize>>>,
}

/// Ordered record references, indexed without duplicating contract payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ContractSelection {
    order: Vec<usize>,
    members: BTreeSet<usize>,
    by_definition: BTreeMap<StableDefPathHash, BTreeMap<EffectKey, Vec<usize>>>,
    by_id: BTreeMap<AnnotationId, Vec<usize>>,
}

impl ContractSelection {
    fn insert(&mut self, position: usize, records: &[FunctionContractAnnotation]) {
        if !self.members.insert(position) {
            return;
        }
        let record = &records[position];
        self.order.push(position);
        self.by_definition
            .entry(record.owner.def_path_hash)
            .or_default()
            .entry(record.effect.clone())
            .or_default()
            .push(position);
        self.by_id.entry(record.id).or_default().push(position);
    }

    fn function(&self, function: FunctionId, effect: &EffectKey) -> &[usize] {
        self.by_definition
            .get(&function.def_path_hash)
            .and_then(|effects| effects.get(effect))
            .map_or(&[], Vec::as_slice)
    }

    fn annotation(&self, id: AnnotationId) -> &[usize] {
        self.by_id.get(&id).map_or(&[], Vec::as_slice)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ContractStore {
    records: Vec<FunctionContractAnnotation>,
    global: ContractSelection,
}

/// Call-surface contracts are global even when report bodies are root scoped.
pub(crate) struct AnnotationWorkspaceIndex {
    store: Arc<ContractStore>,
    body_contracts: Vec<Result<Vec<usize>, AnnotationIndexError>>,
    marker_ids: Vec<Vec<AnnotationId>>,
    bodies_by_definition: BTreeMap<StableDefPathHash, Vec<usize>>,
    overrides: BTreeMap<StableDefPathHash, BTreeMap<EffectKey, usize>>,
    probing: AnnotationProbingFact,
}

impl AnnotationWorkspaceIndex {
    #[allow(
        clippy::too_many_lines,
        reason = "build the shared contract and marker indexes together"
    )]
    pub(crate) fn new(
        artifact: &ArtifactFacts,
        namespaces: &DefinitionNamespaceIndex,
        overrides: &ContractDocOverrides,
        source_overrides: &BTreeMap<StableDefPathHash, ResolvedSourceContractOverride>,
        marker_probing: MarkerProbing,
        effects: &[EffectMetadata],
    ) -> Self {
        let probing = match marker_probing {
            MarkerProbing::SourceCallsite => AnnotationProbingFact::SourceCallsite,
            MarkerProbing::MacroDefinitionFirst => AnnotationProbingFact::MacroDefinitionFirst,
        };
        let mut ids = BTreeMap::new();
        let mut contracts = ContractAccumulator::default();
        let mut bodies_by_definition = BTreeMap::<_, Vec<_>>::new();
        let mut body_contracts = Vec::new();
        let mut marker_ids = Vec::new();
        for (position, body) in artifact.functions.iter().enumerate() {
            bodies_by_definition
                .entry(body.function.def_path_hash)
                .or_default()
                .push(position);
            let mut positions = Vec::new();
            let mut invalid = false;
            let mut body_ids = Vec::new();
            for marker in &body.markers {
                let id = intern_identity(&mut ids, &marker.identity);
                body_ids.push(id);
                if marker.kind.role != AnnotationRole::Contract
                    || !marker.applicable_probing.contains(&probing)
                {
                    continue;
                }
                let AnnotationTargetFact::Function(owner) = marker.target else {
                    invalid = true;
                    continue;
                };
                positions.push(contracts.push(
                    id,
                    owner,
                    &marker.kind.effect,
                    marker.source_range.as_ref(),
                    &marker.requirements,
                ));
            }
            if let Some(declaration) = &body.contract_declaration {
                positions.extend(push_target_contracts(&mut ids, &mut contracts, declaration));
            }
            // Invalid annotations retain their former root-visible error boundary.
            body_contracts.push(if invalid {
                Err(AnnotationIndexError::new(
                    "function contract annotation has a non-function target",
                ))
            } else {
                Ok(positions)
            });
            marker_ids.push(body_ids);
        }
        let global = index_global_contracts(artifact, &mut ids, &mut contracts);
        let mut override_markdown_by_definition = namespaces
            .iter()
            .filter_map(|(definition, candidates)| {
                overrides
                    .markdown_for_candidates(candidates)
                    .map(|markdown| (*definition, (markdown, None)))
            })
            .collect::<BTreeMap<_, _>>();
        for (definition, source_override) in source_overrides {
            override_markdown_by_definition.insert(
                *definition,
                (
                    source_override.markdown(),
                    Some(source_override.source_range().clone()),
                ),
            );
        }
        let mut override_records = BTreeMap::new();
        for (definition, (markdown, source_range)) in override_markdown_by_definition {
            let source_range = source_range.or_else(|| {
                bodies_by_definition
                    .get(&definition)
                    .into_iter()
                    .flatten()
                    .map(|&position| &artifact.functions[position])
                    .min_by_key(|body| body.function)
                    .and_then(|body| body.source_range.clone())
            });
            let mut selected = BTreeMap::new();
            for effect in effects {
                if let Some(position) = push_override_contract_for_owner(
                    &mut ids,
                    &mut contracts,
                    FunctionId::generic(definition),
                    source_range.as_ref(),
                    contract_doc_summary_from_markdown(markdown, effect.obligation),
                    &effect.key,
                ) {
                    selected.insert(effect.key.clone(), position);
                }
            }
            // An empty replacement still masks all original effects for this definition.
            override_records.insert(definition, selected);
        }
        Self {
            store: Arc::new(ContractStore {
                records: contracts.contracts,
                global,
            }),
            body_contracts,
            marker_ids,
            bodies_by_definition,
            overrides: override_records,
            probing,
        }
    }

    /// A shim with an independent contract remains a callable surface in the graph.
    pub(crate) fn has_surface_contract(&self, definition: StableDefPathHash) -> bool {
        self.store.global.by_definition.contains_key(&definition)
            || self.overrides.contains_key(&definition)
    }

    fn visible_body_positions(&self, graph: &InvocationGraph) -> Vec<usize> {
        let mut positions = graph
            .contract_definitions()
            .filter_map(|definition| self.bodies_by_definition.get(definition))
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        // Precedence follows artifact order, independently of workspace identity numbering.
        positions.sort_unstable();
        positions
    }
}

fn index_global_contracts(
    artifact: &ArtifactFacts,
    ids: &mut BTreeMap<String, AnnotationId>,
    contracts: &mut ContractAccumulator,
) -> ContractSelection {
    let mut global = ContractSelection::default();
    for body in &artifact.functions {
        for call in &body.calls {
            let mut indexed_targets = BTreeSet::new();
            for target in [
                call.target.function_target(),
                call.declaration_target.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if indexed_targets.insert(target.function) {
                    for position in push_target_contracts(ids, contracts, target) {
                        global.insert(position, &contracts.contracts);
                    }
                }
            }
        }
    }
    global
}

fn intern_identity(ids: &mut BTreeMap<String, AnnotationId>, identity: &str) -> AnnotationId {
    if let Some(&id) = ids.get(identity) {
        return id;
    }
    let id = AnnotationId(ids.len());
    ids.insert(identity.to_owned(), id);
    id
}

#[derive(Default)]
struct SiteCommentAccumulator {
    comments: Vec<SiteCommentAnnotation>,
    by_identity_and_target: BTreeMap<(AnnotationId, AnnotationTarget), Vec<usize>>,
}

impl SiteCommentAccumulator {
    fn push(&mut self, comment: SiteCommentAnnotation) {
        let positions = self
            .by_identity_and_target
            .entry((comment.id, comment.target.clone()))
            .or_default();
        if positions
            .iter()
            .any(|&position| self.comments[position] == comment)
        {
            return;
        }
        positions.push(self.comments.len());
        self.comments.push(comment);
    }
}

#[derive(Default)]
struct ContractAccumulator {
    contracts: Vec<FunctionContractAnnotation>,
    by_id: BTreeMap<AnnotationId, Vec<usize>>,
}

impl ContractAccumulator {
    fn push(
        &mut self,
        id: AnnotationId,
        owner: FunctionId,
        effect: &EffectKey,
        source_range: Option<&SourceRangeFact>,
        requirements: &[ContractRequirementFact],
    ) -> usize {
        if let Some(position) = self.by_id.get(&id).and_then(|positions| {
            positions.iter().copied().find(|&position| {
                let existing = &self.contracts[position];
                existing.owner == owner
                    && &existing.effect == effect
                    && existing.source_range.as_ref() == source_range
                    && existing.requirements == requirements
            })
        }) {
            return position;
        }
        let position = self.contracts.len();
        self.by_id.entry(id).or_default().push(position);
        self.contracts.push(FunctionContractAnnotation {
            id,
            owner,
            effect: effect.clone(),
            source_range: source_range.cloned(),
            requirements: requirements.to_vec(),
        });
        position
    }
}

impl AnnotationIndex {
    #[cfg(test)]
    pub fn from_artifact(
        artifact: &ArtifactFacts,
        graph: &InvocationGraph,
    ) -> Result<Self, AnnotationIndexError> {
        let namespaces = artifact.definition_namespace_index();
        Self::from_artifact_with_overrides(
            artifact,
            graph,
            &namespaces,
            &ContractDocOverrides::default(),
            &BTreeMap::new(),
            MarkerProbing::SourceCallsite,
            &crate::effects::selected_effects(&crate::effects::EffectSelection::default()),
        )
    }

    pub fn from_artifact_with_overrides(
        artifact: &ArtifactFacts,
        graph: &InvocationGraph,
        namespaces: &DefinitionNamespaceIndex,
        overrides: &ContractDocOverrides,
        source_overrides: &BTreeMap<StableDefPathHash, ResolvedSourceContractOverride>,
        marker_probing: MarkerProbing,
        effects: &[EffectMetadata],
    ) -> Result<Self, AnnotationIndexError> {
        let workspace = AnnotationWorkspaceIndex::new(
            artifact,
            namespaces,
            overrides,
            source_overrides,
            marker_probing,
            effects,
        );
        Self::from_workspace_index(artifact, graph, &workspace, effects)
    }

    pub(crate) fn from_workspace_index(
        artifact: &ArtifactFacts,
        graph: &InvocationGraph,
        workspace: &AnnotationWorkspaceIndex,
        effects: &[EffectMetadata],
    ) -> Result<Self, AnnotationIndexError> {
        let store = &workspace.store;
        let mut body_contracts = ContractSelection::default();
        let mut override_contracts = ContractSelection::default();
        let mut excluded_global = BTreeSet::new();
        let mut site_comments = SiteCommentAccumulator::default();
        let overridden = graph
            .contract_definitions()
            .filter(|definition| workspace.overrides.contains_key(definition))
            .copied()
            .collect::<BTreeSet<_>>();
        for position in workspace.visible_body_positions(graph) {
            for &record in workspace.body_contracts[position]
                .as_ref()
                .map_err(Clone::clone)?
            {
                if !overridden.contains(&store.records[record].owner.def_path_hash) {
                    body_contracts.insert(record, &store.records);
                    if store.global.members.contains(&record) {
                        excluded_global.insert(record);
                    }
                }
            }
            let body = &artifact.functions[position];
            if !graph.includes_body(body.function) {
                continue;
            }
            for (marker, &id) in body.markers.iter().zip(&workspace.marker_ids[position]) {
                if marker.kind.role != AnnotationRole::Justification
                    || !marker.applicable_probing.contains(&workspace.probing)
                {
                    continue;
                }
                let target = match marker.target {
                    AnnotationTargetFact::Function(function) => {
                        AnnotationTarget::Function(function)
                    }
                    AnnotationTargetFact::Call(call) => {
                        let Some(invocation) = graph.invocation_for_raw_call(body.function, call)
                        else {
                            // Structural raw edges cannot consume invocation annotations.
                            continue;
                        };
                        AnnotationTarget::Invocation { invocation, call }
                    }
                    AnnotationTargetFact::Effect(effect) => AnnotationTarget::Effect {
                        owner: body.function,
                        effect,
                    },
                };
                site_comments.push(SiteCommentAnnotation {
                    justification_count: marker.justification_count,
                    id,
                    effect: marker.kind.effect.clone(),
                    target,
                    source_range: marker.source_range.clone(),
                    satisfactions: marker.satisfactions.clone(),
                });
            }
        }
        for definition in overridden {
            if let Some(buckets) = store.global.by_definition.get(&definition) {
                excluded_global.extend(buckets.values().flatten().copied());
            }
            for effect in effects {
                if let Some(&record) = workspace.overrides[&definition].get(&effect.key) {
                    override_contracts.insert(record, &store.records);
                }
            }
        }

        let original_count = site_comments.comments.len();
        for position in 0..original_count {
            let comment = site_comments.comments[position].clone();
            let AnnotationTarget::Invocation { invocation, .. } = comment.target else {
                continue;
            };
            for alias in graph.invocation_aliases(invocation) {
                let mut projected = comment.clone();
                projected.target = AnnotationTarget::Invocation {
                    invocation: alias,
                    call: graph.invocation(alias).edge().id,
                };
                site_comments.push(projected);
            }
        }

        let site_comments = site_comments.comments;
        let comments_by_target = index_site_comments(&site_comments);
        Ok(Self {
            store: Arc::clone(store),
            body_contracts,
            override_contracts,
            excluded_global,
            site_comments,
            comments_by_target,
        })
    }

    #[must_use]
    pub fn contracts(&self) -> impl ExactSizeIterator<Item = &FunctionContractAnnotation> {
        let remaining = self.body_contracts.order.len() + self.store.global.order.len()
            - self.excluded_global.len()
            + self.override_contracts.order.len();
        ExactContractIter {
            inner: self.active_records(
                &self.body_contracts.order,
                &self.store.global.order,
                &self.override_contracts.order,
            ),
            remaining,
        }
    }

    fn active_records<'a>(
        &'a self,
        body: &'a [usize],
        global: &'a [usize],
        overrides: &'a [usize],
    ) -> impl Iterator<Item = &'a FunctionContractAnnotation> {
        body.iter()
            .chain(
                global
                    .iter()
                    .filter(|position| !self.excluded_global.contains(position)),
            )
            .chain(overrides)
            .map(|&position| &self.store.records[position])
    }

    #[must_use]
    pub fn contract(&self, id: AnnotationId) -> Option<&FunctionContractAnnotation> {
        self.active_records(
            self.body_contracts.annotation(id),
            self.store.global.annotation(id),
            self.override_contracts.annotation(id),
        )
        .next()
    }

    #[must_use]
    pub fn site_comment(&self, id: AnnotationId) -> Option<&SiteCommentAnnotation> {
        self.site_comments.iter().find(|comment| comment.id == id)
    }

    pub fn function_contracts(
        &self,
        function: FunctionId,
        effect: &EffectKey,
    ) -> impl Iterator<Item = &FunctionContractAnnotation> {
        self.active_records(
            self.body_contracts.function(function, effect),
            self.store.global.function(function, effect),
            self.override_contracts.function(function, effect),
        )
    }

    /// Selects the surface contract for a compiler-resolved implementation.
    ///
    /// A contract written on the implementation wins in that domain. When it
    /// is absent, the declared trait/interface contract is the fallback.
    #[must_use]
    pub fn effective_contract(
        &self,
        graph: &InvocationGraph,
        function: crate::trace::FunctionId,
        effect: &EffectKey,
    ) -> Option<&FunctionContractAnnotation> {
        let stable_function = graph.stable_function(function);
        self.function_contracts(stable_function, effect)
            .next()
            .or_else(|| {
                graph
                    .contract_declaration(function)
                    .and_then(|declaration| self.function_contracts(declaration, effect).next())
            })
    }

    pub fn comments_at_raw_call<'a>(
        &'a self,
        invocation: InvocationId,
        call: CallId,
        effect: &EffectKey,
    ) -> impl Iterator<Item = &'a SiteCommentAnnotation> + use<'a> {
        self.comments_at_target(&AnnotationTarget::Invocation { invocation, call }, effect)
    }

    pub fn comments_at_effect(
        &self,
        owner: FunctionId,
        effect: EffectId,
        effect_key: &EffectKey,
    ) -> impl Iterator<Item = &SiteCommentAnnotation> {
        self.comments_at_target(&AnnotationTarget::Effect { owner, effect }, effect_key)
    }

    pub(crate) fn comments_at_target<'a>(
        &'a self,
        target: &AnnotationTarget,
        effect: &EffectKey,
    ) -> impl Iterator<Item = &'a SiteCommentAnnotation> + use<'a> {
        self.comments_by_target
            .get(target)
            .and_then(|effects| effects.get(effect))
            .into_iter()
            .flatten()
            .map(|&position| &self.site_comments[position])
    }
}

fn index_site_comments(
    comments: &[SiteCommentAnnotation],
) -> BTreeMap<AnnotationTarget, BTreeMap<EffectKey, Vec<usize>>> {
    let mut index = BTreeMap::<_, BTreeMap<_, Vec<_>>>::new();
    for (position, comment) in comments.iter().enumerate() {
        index
            .entry(comment.target.clone())
            .or_default()
            .entry(comment.effect.clone())
            .or_default()
            .push(position);
    }
    index
}

/// Filtering shared records must not require materializing a per-root vector.
struct ExactContractIter<I> {
    inner: I,
    remaining: usize,
}

impl<I: Iterator> Iterator for ExactContractIter<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.inner.next();
        if next.is_some() {
            self.remaining -= 1;
        }
        next
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<I: Iterator> ExactSizeIterator for ExactContractIter<I> {}

fn push_override_contract_for_owner(
    ids: &mut BTreeMap<String, AnnotationId>,
    contracts: &mut ContractAccumulator,
    owner: FunctionId,
    source_range: Option<&SourceRangeFact>,
    summary: ContractDocSummary,
    effect: &EffectKey,
) -> Option<usize> {
    if !summary.has_docs {
        return None;
    }
    let identity = format!("override-contract:{effect:?}:{owner:?}");
    let id = intern_identity(ids, &identity);
    let requirements = summary
        .requirements
        .into_iter()
        .map(|requirement| ContractRequirementFact {
            name: requirement.name,
            condition: requirement.condition,
            structural_path: requirement.path,
            source_range: None,
        })
        .collect::<Vec<_>>();
    Some(contracts.push(id, owner, effect, source_range, &requirements))
}

fn push_call_contract(
    ids: &mut BTreeMap<String, AnnotationId>,
    contracts: &mut ContractAccumulator,
    target: &FunctionTargetFact,
    contract: &ContractFact,
    effect: &EffectKey,
) -> usize {
    let identity = format!(
        "call-contract:{effect:?}:{:?}:{:?}",
        target.function, contract.source_range
    );
    let id = intern_identity(ids, &identity);
    contracts.push(
        id,
        target.function,
        effect,
        contract.source_range.as_ref(),
        &contract.requirements,
    )
}

fn push_target_contracts(
    ids: &mut BTreeMap<String, AnnotationId>,
    contracts: &mut ContractAccumulator,
    target: &FunctionTargetFact,
) -> Vec<usize> {
    target
        .contracts
        .effects
        .iter()
        .map(|effect_contract| {
            push_call_contract(
                ids,
                contracts,
                target,
                &effect_contract.contract,
                &effect_contract.effect,
            )
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationIndexError {
    message: String,
}

impl AnnotationIndexError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AnnotationIndexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AnnotationIndexError {}
