use crate::compiler::invocations::InvocationGraph;
use crate::trace::routes::RouteContext;
use crate::trace::{FunctionId, InvocationId};

/// The diagnostic source stays fixed while untrusted bodies replace its owner.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectProvenance {
    pub origin: FunctionId,
    effective_crate: u64,
    through_callback: bool,
    pub(crate) route: Option<RouteContext>,
}

#[derive(Clone, Copy)]
pub enum EvidenceContext {
    SourceComment,
    InvocationComment,
    ContractBoundary,
    TrustedBoundary { function: FunctionId },
}

/// Function-scoped trust applies to a defining body. Foreign instantiated
/// bodies require crate-wide trust in their consumer context.
pub fn body_context_is_trusted(
    graph: &InvocationGraph,
    function: FunctionId,
    trusts_function: impl Fn(FunctionId) -> bool,
    trusts_context: impl Fn(u64) -> bool,
) -> bool {
    let context = graph.body_context(function);
    if context
        == graph
            .stable_function(function)
            .def_path_hash
            .stable_crate_id()
    {
        trusts_function(function)
    } else {
        trusts_context(context)
    }
}

impl EffectProvenance {
    #[must_use]
    pub fn new(graph: &InvocationGraph, origin: FunctionId) -> Self {
        Self {
            origin,
            effective_crate: graph.body_context(origin),
            through_callback: false,
            route: None,
        }
    }

    pub(crate) fn for_definition(graph: &InvocationGraph, function: FunctionId) -> Self {
        let mut probe = Self::new(graph, function);
        probe.effective_crate = graph
            .stable_function(function)
            .def_path_hash
            .stable_crate_id();
        probe
    }

    pub(crate) fn at_entry(&self, function: FunctionId) -> bool {
        use crate::trace::routes::TrustedEntry;
        match self.route {
            None => true,
            Some(context) => match context.entry {
                Some(TrustedEntry::Root(root)) => root == function,
                Some(TrustedEntry::Invocation { target, .. }) => target == function,
                None => false,
            },
        }
    }

    #[must_use]
    pub fn effective_crate(&self) -> u64 {
        self.effective_crate
    }

    pub fn cross_invocation(&mut self, graph: &InvocationGraph, invocation: InvocationId) {
        self.through_callback |= graph.invocation(invocation).invokes_callable_parameter();
    }

    pub fn enter(&mut self, graph: &InvocationGraph, function: FunctionId, trusted: bool) {
        if !trusted {
            self.effective_crate = graph.body_context(function);
        }
    }

    #[must_use]
    pub fn allows(&self, graph: &InvocationGraph, evidence: EvidenceContext) -> bool {
        match evidence {
            EvidenceContext::SourceComment => true,
            EvidenceContext::InvocationComment | EvidenceContext::ContractBoundary => {
                !self.through_callback
            }
            EvidenceContext::TrustedBoundary { function } => {
                let owner = graph
                    .stable_function(function)
                    .def_path_hash
                    .stable_crate_id();
                self.effective_crate == owner || graph.is_dependency(owner, self.effective_crate)
            }
        }
    }
}
