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
    // Coverage also queries declarations and missing bodies, including definitions
    // matching both namespace lists. Keep those matches independent.
    trusted_definitions: BTreeSet<StableDefPathHash>,
    ignored_definitions: BTreeSet<StableDefPathHash>,
    trusted_contexts: BTreeSet<u64>,
    trusted_functions: BTreeSet<FunctionId>,
    ignored_functions: BTreeSet<FunctionId>,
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
            if config
                .ignored_namespaces()
                .best_candidates_match(candidates)
                .is_some()
            {
                ignored_definitions.insert(*definition);
            }
            if config
                .trusted_boundary_namespaces()
                .best_candidates_match(candidates)
                .is_some()
            {
                trusted_definitions.insert(*definition);
                if candidates.iter().any(|path| {
                    !path.contains("::")
                        && config
                            .trusted_boundary_namespaces()
                            .best_match(path)
                            .is_some()
                }) {
                    trusted_contexts.insert(definition.stable_crate_id());
                }
            }
        }
        let mut ignored_functions = BTreeSet::new();
        let mut trusted_functions = BTreeSet::new();
        let ignored_invocations = graph
            .invocations()
            .filter(|invocation| {
                invocation.is_suppressed_by_compiler_context()
                    || invocation.provenance().shim.is_some_and(|shim| {
                        let definition = graph.stable_function(shim).def_path_hash;
                        ignored_definitions.contains(&definition)
                            || (trusted_definitions.contains(&definition)
                                && EffectProvenance::new(graph, shim).allows(
                                    graph,
                                    EvidenceContext::TrustedBoundary { function: shim },
                                ))
                    })
                    || invocation.macro_provenance().iter().any(|frame| {
                        config
                            .ignored_namespaces()
                            .best_match(&frame.display_path)
                            .is_some()
                    })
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
                    ignored_functions.extend(graph.function_aliases(definition));
                }
            }
        }
        for body in graph.included_body_facts(artifact) {
            let definition = &body.function.def_path_hash;
            if ignored_definitions.contains(definition) {
                ignored_functions.extend(graph.function_aliases(body.function));
            } else if trusted_definitions.contains(definition) {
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
            ignored_definitions,
            trusted_contexts,
            trusted_functions,
            ignored_functions,
            trusted_coverage_bodies,
            ignored_invocations,
        }
    }

    pub(crate) fn is_ignored_definition(&self, definition: StableFunctionId) -> bool {
        self.ignored_definitions.contains(&definition.def_path_hash)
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
    pub fn is_opaque_on_path(
        &self,
        graph: &InvocationGraph,
        function: FunctionId,
        path: &EffectProvenance,
    ) -> bool {
        self.is_ignored_function(function) || self.is_trusted_on_path(graph, function, path)
    }

    #[must_use]
    pub fn is_ignored_function(&self, function: FunctionId) -> bool {
        self.ignored_functions.contains(&function)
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
