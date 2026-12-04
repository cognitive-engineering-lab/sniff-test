use crate::artifact::CallbackBoundary;
use crate::compiler::invocations::InvocationGraph;
use crate::trace::{FunctionId, InvocationId, PropagationEdge};

/// The diagnostic source stays fixed while untrusted bodies replace its owner.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectProvenance {
    pub origin: FunctionId,
    effective_crate: u64,
    pending_callbacks: Vec<CallbackBoundary>,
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
            effective_crate: graph
                .shim_consumer(origin)
                .unwrap_or_else(|| defining_crate(graph, origin)),
            pending_callbacks: Vec::new(),
        }
    }

    pub(crate) fn for_body_context(graph: &InvocationGraph, origin: FunctionId) -> Self {
        Self {
            origin,
            effective_crate: graph.body_context(origin),
            pending_callbacks: Vec::new(),
        }
    }

    #[must_use]
    pub fn effective_crate(&self) -> u64 {
        self.effective_crate
    }

    pub fn cross_invocation(
        &mut self,
        graph: &InvocationGraph,
        invocation: InvocationId,
        callee: FunctionId,
    ) {
        self.cross_call(graph, invocation, callee, None);
    }

    pub(crate) fn cross_call(
        &mut self,
        graph: &InvocationGraph,
        invocation: InvocationId,
        callee: FunctionId,
        call: Option<crate::artifact::CallId>,
    ) {
        let site = graph.invocation(invocation);
        if self.pending_callbacks.is_empty() && !site.invokes_callable_parameter() {
            return;
        }
        let owner = graph.stable_function(site.caller()).def_path_hash;
        let raw_calls = graph.raw_calls_reaching(invocation, callee);
        let routes = graph.source_edges(invocation).iter().filter(|edge| {
            call.is_none_or(|id| id == edge.id) && raw_calls.clone().any(|id| id == edge.id)
        });
        if routes.clone().next().is_none() && site.invokes_callable_parameter() {
            self.pending_callbacks = vec![CallbackBoundary::Unknown];
            return;
        }
        // Follow the invoked parameter across each forwarding call. Two arguments
        // can instantiate to the same function item while only one is forwarded.
        let mut pending = Vec::new();
        for boundary in self.pending_callbacks.drain(..) {
            match boundary {
                CallbackBoundary::ClosureOwner(def) if def == owner => {}
                CallbackBoundary::FunctionParameter(index) => {
                    let mut bindings = routes.clone().peekable();
                    if bindings.peek().is_none() {
                        pending.push(CallbackBoundary::Unknown);
                    }
                    for edge in bindings {
                        match edge
                            .callable_arguments
                            .iter()
                            .find(|arg| arg.callee_parameter == index)
                        {
                            Some(arg) => pending.extend(
                                arg.caller_parameter
                                    .map(CallbackBoundary::FunctionParameter),
                            ),
                            None => pending.push(CallbackBoundary::Unknown),
                        }
                    }
                }
                boundary => pending.push(boundary),
            }
        }
        pending.extend(routes.filter_map(|edge| edge.callback_boundary));
        pending.sort_unstable();
        pending.dedup();
        self.pending_callbacks = pending;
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
        if matches!(edge, PropagationEdge::TransparentBody(_)) {
            let owner = graph.stable_function(function).def_path_hash;
            self.pending_callbacks
                .retain(|boundary| *boundary != CallbackBoundary::ClosureOwner(owner));
        }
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
                self.pending_callbacks.is_empty()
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
