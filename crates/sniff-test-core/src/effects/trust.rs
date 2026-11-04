use std::collections::BTreeSet;

use crate::trace::FunctionId;

use crate::compiler::invocations::InvocationGraph;

/// Untrusted implementation crates crossed from the source toward its callers.
/// A boundary may cover these crates only through its own dependency tree;
/// independently trusted implementations need no additional dependency trust.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustPath {
    implementation_crates: BTreeSet<u64>,
    /// Once supplied behavior leaves its implementation, consumer evidence
    /// cannot discharge it. Included in state identity and contract handoffs.
    callback: bool,
}

impl TrustPath {
    pub fn tunnel_callback(&mut self) {
        self.callback = true;
    }

    pub fn is_callback(&self) -> bool {
        self.callback
    }

    #[must_use]
    pub fn new(graph: &InvocationGraph, source: FunctionId) -> Self {
        let mut path = Self::default();
        path.enter(graph, source);
        path
    }

    pub fn enter(&mut self, graph: &InvocationGraph, function: FunctionId) {
        self.implementation_crates
            .insert(Self::crate_id(graph, function));
        self.enter_behavioral_provenance(graph, function);
    }

    /// Record consumer-selected behavior even when definition ownership is trusted.
    pub fn enter_behavioral_provenance(&mut self, graph: &InvocationGraph, function: FunctionId) {
        self.implementation_crates
            .extend(graph.behavioral_provenance_crates(function));
    }

    #[must_use]
    pub fn allows_boundary(&self, graph: &InvocationGraph, boundary: FunctionId) -> bool {
        if self.is_callback() {
            return false;
        }
        let owner = Self::crate_id(graph, boundary);
        self.implementation_crates
            .iter()
            .all(|crate_id| *crate_id == owner || graph.is_dependency(owner, *crate_id))
    }

    fn crate_id(graph: &InvocationGraph, function: FunctionId) -> u64 {
        graph
            .stable_function(function)
            .def_path_hash
            .stable_crate_id()
    }
}
