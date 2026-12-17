//! Resolved namespace and invocation boundaries shared by all occurrences of an effect.
use super::provenance::{EffectProvenance, EvidenceContext};
use crate::artifact::{
    ArtifactFacts, DefinitionNamespaceIndex, FunctionId as StableFunctionId, StableDefPathHash,
};
use crate::compiler::invocations::InvocationGraph;
use crate::config::EffectConfig;
use crate::trace::{FunctionId, InvocationId};
use std::collections::BTreeSet;

#[derive(Default)]
pub struct EffectBoundaries {
    trusted_definitions: BTreeSet<StableDefPathHash>,
    trusted_contexts: BTreeSet<u64>,
    trusted_functions: BTreeSet<FunctionId>,
    ignored_contracts: BTreeSet<FunctionId>,
    trusted_coverage_bodies: BTreeSet<FunctionId>,
    ignored_invocations: BTreeSet<InvocationId>,
}

impl EffectBoundaries {
    pub fn resolve(
        artifact: &ArtifactFacts,
        graph: &InvocationGraph,
        namespaces: &DefinitionNamespaceIndex,
        config: &EffectConfig,
    ) -> Self {
        let mut trusted_definitions = BTreeSet::new();
        let mut ignored_definitions = BTreeSet::new();
        let mut trusted_contexts = BTreeSet::new();
        for (definition, candidates) in namespaces.iter() {
            // Ignoring a namespace adds contract suppression to ordinary trust.
            let ignored = config
                .ignored_namespaces
                .best_candidates_match(candidates)
                .is_some();
            if ignored {
                ignored_definitions.insert(*definition);
            }
            if ignored
                || config
                    .trusted_boundary_namespaces
                    .best_candidates_match(candidates)
                    .is_some()
            {
                trusted_definitions.insert(*definition);
                if candidates
                    .iter()
                    .any(|path| !path.contains("::") && config.trusts_path(path))
                {
                    trusted_contexts.insert(definition.stable_crate_id());
                }
            }
        }
        let mut ignored_contracts = BTreeSet::new();
        let mut trusted_functions = BTreeSet::new();
        let ignored_invocations = graph
            .invocations()
            .filter(|invocation| {
                invocation.is_suppressed_by_compiler_context()
                    || invocation.provenance().adapters.iter().any(|&adapter| {
                        let definition = graph.stable_function(adapter).def_path_hash;
                        trusted_definitions.contains(&definition)
                            && EffectProvenance::new(graph, adapter).allows(
                                graph,
                                EvidenceContext::TrustedBoundary { function: adapter },
                            )
                    })
                    || invocation
                        .macro_provenance()
                        .iter()
                        .any(|frame| config.trusts_path(&frame.display_path))
            })
            .map(crate::compiler::invocations::Invocation::id)
            .collect();
        // Callable declarations may expose contracts without an included body.
        // Resolve ignore policy for those surfaces as well as concrete bodies.
        for function in graph.contract_visible_functions() {
            for definition in [
                Some(graph.stable_function(function)),
                graph.contract_declaration(function),
            ]
            .into_iter()
            .flatten()
            {
                if ignored_definitions.contains(&definition.def_path_hash) {
                    ignored_contracts.extend(graph.function_aliases(definition));
                }
            }
        }
        for body in graph.included_body_facts(artifact) {
            let definition = &body.function.def_path_hash;
            if ignored_definitions.contains(definition) {
                ignored_contracts.extend(graph.function_aliases(body.function));
            }
            if trusted_definitions.contains(definition) {
                trusted_functions.extend(graph.function_aliases(body.function));
            }
        }
        let trusted_coverage_bodies = (0..graph.function_count())
            .map(FunctionId::from_index)
            .filter(|&function| {
                super::provenance::body_context_is_trusted(
                    graph,
                    function,
                    |f| trusted_functions.contains(&f),
                    |context| trusted_contexts.contains(&context),
                )
            })
            .collect();
        Self {
            trusted_definitions,
            trusted_contexts,
            trusted_functions,
            ignored_contracts,
            trusted_coverage_bodies,
            ignored_invocations,
        }
    }

    pub(crate) fn is_trusted_definition(&self, definition: StableFunctionId) -> bool {
        self.trusted_definitions.contains(&definition.def_path_hash)
    }

    /// Missing-body coverage uses configured definition trust even when the body is unavailable.
    pub(crate) fn configured_body_trust(
        &self,
        graph: &InvocationGraph,
        function: FunctionId,
    ) -> bool {
        super::provenance::body_context_is_trusted(
            graph,
            function,
            |f| self.is_trusted_definition(graph.stable_function(f)),
            |context| self.trusted_contexts.contains(&context),
        )
    }

    pub(crate) fn is_trusted_on_path(
        &self,
        graph: &InvocationGraph,
        function: FunctionId,
        path: &EffectProvenance,
    ) -> bool {
        self.is_trusted_function(function)
            && path.allows(graph, EvidenceContext::TrustedBoundary { function })
    }

    #[must_use]
    pub(crate) fn ignores_contract(&self, function: FunctionId) -> bool {
        self.ignored_contracts.contains(&function)
    }

    #[must_use]
    pub fn is_trusted_function(&self, function: FunctionId) -> bool {
        self.trusted_functions.contains(&function)
    }

    #[must_use]
    pub fn is_trusted_coverage_body(&self, function: FunctionId) -> bool {
        self.trusted_coverage_bodies.contains(&function)
    }

    #[must_use]
    pub fn is_ignored_invocation(&self, invocation: InvocationId) -> bool {
        self.ignored_invocations.contains(&invocation)
    }
}
