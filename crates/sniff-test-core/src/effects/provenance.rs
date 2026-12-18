use crate::artifact::{CallableOrigin, CallableParameter, CallbackBoundary};
use crate::compiler::invocations::InvocationGraph;
use crate::trace::{FunctionId, InvocationId};

/// Path-dependent context used to evaluate trust and callback boundaries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectProvenance {
    effective_crate: u64,
    pending_callbacks: Vec<CallbackBoundary>,
    supplier: Option<CallbackSupplier>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CallbackSupplier {
    Parameter(CallableParameter),
    Site(InvocationId),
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
            effective_crate: graph
                .adapter_consumer(origin)
                .unwrap_or_else(|| defining_crate(graph, origin)),
            pending_callbacks: Vec::new(),
            supplier: None,
        }
    }

    pub(crate) fn for_body_context(graph: &InvocationGraph, origin: FunctionId) -> Self {
        Self {
            effective_crate: graph.body_context(origin),
            pending_callbacks: Vec::new(),
            supplier: None,
        }
    }

    #[must_use]
    pub fn effective_crate(&self) -> u64 {
        self.effective_crate
    }

    pub(crate) fn track_supplier(&mut self, boundary: Option<CallbackBoundary>) {
        if let Some(CallbackBoundary::Parameter(index)) = boundary {
            self.supplier = Some(CallbackSupplier::Parameter(index));
        }
    }

    pub(crate) fn supplier_site(&self) -> Option<InvocationId> {
        match self.supplier {
            Some(CallbackSupplier::Site(site)) => Some(site),
            _ => None,
        }
    }

    pub fn cross_invocation(&mut self, graph: &InvocationGraph, invocation: InvocationId) {
        let site = graph.invocation(invocation);
        if let Some(&adapter) = site.provenance().adapters.first() {
            self.effective_crate = graph.body_context(adapter);
        }
        let binding = |index: &CallableParameter| index.resolve(&site.edge().callable_arguments);
        if let Some(CallbackSupplier::Parameter(index)) = &self.supplier {
            self.supplier = binding(index).map(|origin| match origin {
                CallableOrigin::Forwarded(parameter) => CallbackSupplier::Parameter(parameter),
                CallableOrigin::Local => {
                    // The caller selected the callback, even if another crate
                    // provided the adapter's dispatch context.
                    self.effective_crate = defining_crate(graph, site.caller());
                    CallbackSupplier::Site(invocation)
                }
            });
        }
        if self.pending_callbacks.is_empty() && !site.invokes_callable_parameter() {
            return;
        }
        let owner = graph.stable_function(site.caller()).def_path_hash;
        // Follow the invoked parameter across each forwarding call. Two arguments
        // can instantiate to the same function item while only one is forwarded.
        let mut pending = Vec::new();
        for boundary in self.pending_callbacks.drain(..) {
            match boundary {
                CallbackBoundary::ClosureOwner(def) if def == owner => {}
                CallbackBoundary::Parameter(index) => match binding(&index) {
                    Some(CallableOrigin::Forwarded(param)) => {
                        pending.push(CallbackBoundary::Parameter(param));
                    }
                    Some(CallableOrigin::Local) => {}
                    None => pending.push(CallbackBoundary::Unknown),
                },
                boundary => pending.push(boundary),
            }
        }
        pending.extend(site.provenance().callback.clone());
        pending.sort_unstable();
        pending.dedup();
        self.pending_callbacks = pending;
    }

    pub fn enter(&mut self, graph: &InvocationGraph, function: FunctionId, trusted: bool) {
        // The instantiating crate supplies the callable adapted by this body.
        if let Some(consumer) = graph.adapter_consumer(function) {
            self.effective_crate = consumer;
        } else if !trusted {
            self.effective_crate = defining_crate(graph, function);
        }
    }

    pub(crate) fn enter_caller(
        &mut self,
        graph: &InvocationGraph,
        function: FunctionId,
        invocation: InvocationId,
        trusted: bool,
    ) {
        // Invoking a callable parameter does not take ownership of its behavior.
        let invokes_callback = graph.invocation(invocation).invokes_callable_parameter();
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
