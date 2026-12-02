use crate::compiler::invocations::InvocationGraph;
use crate::trace::routes::RouteContext;
use crate::trace::{FunctionId, InvocationId, PropagationEdge};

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
        let mut provenance = Self::for_definition(graph, origin);
        if let Some(consumer) = graph.shim_consumer(origin) {
            provenance.effective_crate = consumer;
        }
        provenance
    }

    pub(crate) fn for_definition(graph: &InvocationGraph, origin: FunctionId) -> Self {
        Self {
            origin,
            effective_crate: defining_crate(graph, origin),
            through_callback: false,
            route: None,
        }
    }

    pub(crate) fn for_coverage(graph: &InvocationGraph, origin: FunctionId) -> Self {
        Self {
            effective_crate: graph.body_context(origin),
            ..Self::for_definition(graph, origin)
        }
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
        // The instantiating crate supplies the callable adapted by this shim.
        if let Some(consumer) = graph.shim_consumer(function) {
            self.effective_crate = consumer;
        } else if !trusted {
            self.effective_crate = defining_crate(graph, function);
        }
    }

    pub(crate) fn enter_caller(
        &mut self,
        graph: &InvocationGraph,
        function: FunctionId,
        edge: PropagationEdge,
        trusted: bool,
    ) {
        // Invoking a callable parameter does not take ownership of its behavior.
        let invokes_callback = matches!(edge, PropagationEdge::Invocation(invocation)
            if graph.invocation(invocation).invokes_callable_parameter());
        self.enter(graph, function, trusted || invokes_callback);
    }

    pub(crate) fn enter_coverage(
        &mut self,
        graph: &InvocationGraph,
        function: FunctionId,
        trusted: bool,
    ) {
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
                let owner = defining_crate(graph, function);
                self.effective_crate == owner || graph.is_dependency(owner, self.effective_crate)
            }
        }
    }
}

fn defining_crate(graph: &InvocationGraph, function: FunctionId) -> u64 {
    graph
        .stable_function(function)
        .def_path_hash
        .stable_crate_id()
}
