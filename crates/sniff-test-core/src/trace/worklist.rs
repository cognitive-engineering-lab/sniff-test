//! Fixed-point propagation of concrete operations and documented call occurrences.
//! Both stop at eligible function contracts. Each call to that function independently
//! introduces its own obligation in the caller's execution context.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use rustc_data_structures::fx::{FxHashMap, FxHashSet};

use crate::artifact::{CallId, EffectKey};
use crate::compiler::invocations::InvocationGraph;
use crate::effects::concrete::{ConcreteEffect, ConcreteEffectState, ConcreteTermination};
use crate::effects::obligation::{
    ObligationState, ObligationTermination, TrackedEffect, TrackedOrigin, TrackedState,
    TrackedTermination,
};
use crate::effects::provenance::EvidenceContext;

use super::routes::{EdgeScope, RootRoutes, SiteRoutes};
use super::{
    EffectTrace, FunctionId, HandledTrace, InvocationId, PropagatedSite, Propagation,
    PropagationEdge, PropagationSites, TerminationSite, TraceNode, TraceNodeId, TraceOutcome,
    TraceSite, UnknownBoundary, UnknownTrace,
};

/// Propagate one effect along the routes discovered from the report roots.
#[must_use]
pub fn trace_effect(
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, ConcreteEffect<'_>>,
    effect: &EffectKey,
    routes: &RootRoutes<'_>,
    can_contain: Option<&super::ContainmentCheck<'_>>,
) -> EffectTrace {
    let measure = std::env::var_os("SNIFF_PROPAGATION_STATS").is_some();
    let start = measure.then(std::time::Instant::now);
    let mut tracer = Tracer {
        expanded: 0,
        can_contain,
        graph,
        tracked,
        effect,
        routes,
        site_routes: routes.site_routes(can_contain),
        trace: EffectTrace::default(),
        queue: VecDeque::new(),
        seen: FxHashSet::default(),
        obligations: ObligationCache::default(),
    };
    tracer.seed_concrete();
    tracer.seed_invocations();
    while let Some(node) = tracer.queue.pop_front() {
        tracer.visit(node);
    }
    if let Some(start) = start {
        eprintln!(
            "sniff-propagation {} {} {}",
            start.elapsed().as_nanos(),
            tracer.expanded,
            tracer.trace.nodes.len()
        );
    }
    tracer.trace
}

#[derive(PartialEq, Eq, Hash)]
struct Position {
    origin: TrackedOrigin,
    function: FunctionId,
    root: usize,
    state: StateIdentity,
    sites: PropagationSites,
}

#[derive(PartialEq, Eq, Hash)]
enum StateIdentity {
    Concrete(ConcreteEffectState),
    Obligation(*const ObligationState),
}

impl From<&TrackedState> for StateIdentity {
    fn from(state: &TrackedState) -> Self {
        match state {
            TrackedState::Concrete(state) => Self::Concrete(state.clone()),
            TrackedState::Obligation(state) => Self::Obligation(Arc::as_ptr(state)),
        }
    }
}

/// Scoped to one graph and effect policy. An interned allocation's address
/// identifies its full state for the lifetime of this cache.
#[derive(Default)]
struct ObligationCache {
    states: FxHashSet<Arc<ObligationState>>,
    transitions:
        FxHashMap<(*const ObligationState, PropagatedSite), Propagation<Arc<ObligationState>>>,
}

impl ObligationCache {
    fn intern(&mut self, state: ObligationState) -> Arc<ObligationState> {
        if let Some(shared) = self.states.get(&state) {
            return Arc::clone(shared);
        }
        let shared = Arc::new(state);
        self.states.insert(Arc::clone(&shared));
        shared
    }
}

struct Tracer<'t, 'e, 'a, 'c> {
    expanded: usize,
    can_contain: Option<&'t super::ContainmentCheck<'t>>,
    graph: &'t InvocationGraph,
    tracked: &'t TrackedEffect<'e, 'a, ConcreteEffect<'c>>,
    effect: &'t EffectKey,
    routes: &'t RootRoutes<'t>,
    site_routes: SiteRoutes<'t, 't>,
    trace: EffectTrace,
    queue: VecDeque<TraceNodeId>,
    seen: FxHashSet<Position>,
    obligations: ObligationCache,
}

impl Tracer<'_, '_, '_, '_> {
    fn seed_concrete(&mut self) {
        let concrete = self.tracked.concrete();
        let routes = self.routes;
        for seed in concrete.sources() {
            if !routes.admits(seed.owner, EdgeScope::Body) {
                continue;
            }
            let origin = TrackedOrigin::Concrete(seed.origin);
            if let Some(termination) =
                concrete.terminate(&seed.state, TraceSite::Source(&seed.origin))
            {
                self.handled(
                    origin,
                    None,
                    TerminationSite::Source(origin),
                    TrackedTermination::Concrete(termination),
                );
            } else {
                for root in routes.roots_for(seed.owner, EdgeScope::Body) {
                    self.enqueue(
                        origin,
                        (seed.owner, root),
                        TrackedState::Concrete(seed.state.clone()),
                        PropagationSites::default(),
                    );
                }
            }
        }
    }

    fn seed_invocations(&mut self) {
        let routes = self.routes;
        let obligations = self.tracked.obligations();
        for (contract, function) in obligations.contract_sites(self.effect) {
            if !routes.admits(function, EdgeScope::Signature) {
                continue;
            }

            let mut pending = vec![function];
            let mut visited = BTreeSet::new();
            while let Some(target) = pending.pop() {
                if !visited.insert(target) {
                    continue;
                }
                for (edge, caller) in routes.parents(target, EdgeScope::Signature) {
                    let PropagationEdge::Invocation(invocation) = edge else {
                        if obligations.allows_transparent_edge(self.effect, edge, caller)
                            && obligations.boundary_contract(caller, self.effect).is_none()
                        {
                            pending.push(caller);
                        }
                        continue;
                    };
                    if !obligations.caller_selected(caller) {
                        continue;
                    }
                    let state = self
                        .obligations
                        .intern(obligations.invocation_state(contract, target, caller));
                    for call in self.graph.call_occurrences(invocation, target) {
                        let origin = TrackedOrigin::DocumentedInvocation {
                            contract: contract.id(),
                            invocation,
                            call,
                        };
                        for root in routes.roots_for(caller, EdgeScope::Body) {
                            self.enqueue(
                                origin,
                                (target, root),
                                TrackedState::Obligation(Arc::clone(&state)),
                                PropagationSites::default(),
                            );
                        }
                    }
                }
            }
        }
    }

    fn visit(&mut self, node: TraceNodeId) {
        let current = &self.trace.nodes[node.index()];
        let (origin, function) = (*current.origin(), current.function());
        if let TrackedOrigin::DocumentedInvocation {
            invocation, call, ..
        } = origin
            && current
                .state()
                .obligation()
                .is_some_and(|state| !state.crossed_invocation())
        {
            self.step(
                node,
                PropagationEdge::Invocation(invocation),
                self.graph.caller(invocation),
                EdgeScope::Signature,
                call,
            );
            return;
        }
        if let Some(termination) = self.function_stop(node) {
            self.handled(
                origin,
                Some(node),
                TerminationSite::Function(function),
                termination,
            );
            return;
        }
        self.step_to_callers(node);
    }

    fn function_stop(&self, node: TraceNodeId) -> Option<TrackedTermination> {
        let current = &self.trace.nodes[node.index()];
        if self
            .tracked
            .obligations()
            .boundary_contract(current.function(), self.effect)
            .is_some()
            && provenance(current.state()).allows(self.graph, EvidenceContext::ContractBoundary)
        {
            return Some(TrackedTermination::ContractBoundary);
        }
        if let TrackedState::Concrete(state) = current.state()
            && let Some(reason) = self
                .tracked
                .concrete()
                .terminate(state, TraceSite::Function(current.function()))
        {
            return Some(TrackedTermination::Concrete(reason));
        }
        let function = current.function();
        if self.tracked.concrete().is_trusted_function(function)
            && provenance(current.state())
                .allows(self.graph, EvidenceContext::TrustedBoundary { function })
        {
            return Some(match current.state() {
                TrackedState::Concrete(_) => {
                    TrackedTermination::Concrete(ConcreteTermination::TrustedBoundary)
                }
                TrackedState::Obligation(_) => {
                    TrackedTermination::Obligation(ObligationTermination::TrustedBoundary)
                }
            });
        }
        None
    }

    fn step_to_callers(&mut self, node: TraceNodeId) {
        let routes = self.routes;
        let current = &self.trace.nodes[node.index()];
        let (origin, function, root) = (*current.origin(), current.function(), current.root);
        let scope = match current.state() {
            TrackedState::Concrete(_) => EdgeScope::Body,
            TrackedState::Obligation(_) => EdgeScope::Signature,
        };
        if routes.is_root(function, root) {
            self.escaped(origin, node);
            return;
        }
        let mut parents = routes.parents_for(function, scope, root).peekable();
        if parents.peek().is_none() {
            self.escaped(origin, node);
            return;
        }
        for (edge, parent) in parents {
            if let PropagationEdge::Invocation(invocation) = edge {
                for call in self.graph.call_occurrences(invocation, function) {
                    self.step(node, edge, parent, scope, call);
                }
            } else {
                self.step(node, edge, parent, scope, None);
            }
        }
    }

    fn step(
        &mut self,
        node: TraceNodeId,
        edge: PropagationEdge,
        parent: FunctionId,
        scope: EdgeScope,
        call: Option<CallId>,
    ) {
        let current = &self.trace.nodes[node.index()];
        let (origin, function, root, sites) = (
            *current.origin(),
            current.function(),
            current.root,
            current.sites,
        );
        self.expanded += 1;
        let site = PropagatedSite {
            edge,
            target: function,
            call,
        };
        match self.propagate(node, site) {
            Propagation::Follow(next) => {
                if let PropagationEdge::Invocation(invocation) = edge
                    && let (Some(prior), Some(next)) = (
                        self.trace.nodes[node.index()].state().obligation(),
                        next.obligation(),
                    )
                    && next.remaining().len() < prior.remaining().len()
                {
                    // Record evidence even if an equal destination state
                    // is already present in the fixed point.
                    self.trace
                        .obligation_invocations
                        .push((node, invocation, call));
                }
                if let Some((invocation, termination)) = self.invocation_termination(&next, edge) {
                    self.handled(
                        origin,
                        Some(node),
                        TerminationSite::Invocation { invocation, call },
                        termination,
                    );
                    return;
                }
                let next_sites = self.propagate_sites(sites, site, scope);
                self.enqueue(origin, (parent, root), next, next_sites);
            }
            Propagation::Ignore => {}
            Propagation::Unknown(boundary) => self.unknown_boundary(origin, node, boundary),
        }
    }

    fn propagate_sites(
        &self,
        mut sites: PropagationSites,
        site: PropagatedSite,
        scope: EdgeScope,
    ) -> PropagationSites {
        let PropagatedSite { edge, target, call } = site;
        if let PropagationEdge::Invocation(invocation) = edge {
            if scope == EdgeScope::Signature {
                sites.source.get_or_insert(site);
            }
            if let Some(call) = self.graph.call_edge(invocation, target, call) {
                sites.anchor = Some(site);
                if self.can_contain.is_some_and(|check| {
                    check(
                        self.graph.stable_function(self.graph.caller(invocation)),
                        call.id,
                    )
                }) {
                    sites.containment = Some(site);
                }
                if scope == EdgeScope::Signature {
                    sites.diagnostic_source.get_or_insert(site);
                }
            }
        } else {
            sites.anchor = Some(site);
            if scope == EdgeScope::Signature {
                sites.diagnostic_source.get_or_insert(site);
            }
        }
        sites
    }

    fn propagate(&mut self, node: TraceNodeId, site: PropagatedSite) -> Propagation<TrackedState> {
        match self.trace.nodes[node.index()].state() {
            TrackedState::Concrete(state) => self
                .tracked
                .concrete()
                .propagate(state, site.edge, site.call)
                .map(TrackedState::Concrete),
            TrackedState::Obligation(state) => {
                let key = (Arc::as_ptr(state), site);
                if let Some(next) = self.obligations.transitions.get(&key) {
                    return next.clone().map(TrackedState::Obligation);
                }
                let next = self
                    .tracked
                    .obligations()
                    .propagate(state, site.edge, site.call)
                    .map(|next| self.obligations.intern(next));
                self.obligations.transitions.insert(key, next.clone());
                next.map(TrackedState::Obligation)
            }
        }
    }

    fn invocation_termination(
        &self,
        state: &TrackedState,
        edge: PropagationEdge,
    ) -> Option<(InvocationId, TrackedTermination)> {
        let PropagationEdge::Invocation(invocation) = edge else {
            return None;
        };
        let termination = match state {
            TrackedState::Concrete(state) => self
                .tracked
                .concrete()
                .terminate(state, TraceSite::Invocation(invocation))
                .map(TrackedTermination::Concrete),
            TrackedState::Obligation(state) => {
                state.termination().map(TrackedTermination::Obligation)
            }
        }?;
        Some((invocation, termination))
    }

    fn enqueue(
        &mut self,
        origin: TrackedOrigin,
        (function, root): (FunctionId, usize),
        state: TrackedState,
        mut sites: PropagationSites,
    ) {
        self.site_routes.retain(root, function, &mut sites);
        if !self.seen.insert(Position {
            origin,
            function,
            root,
            state: StateIdentity::from(&state),
            sites,
        }) {
            return;
        }
        let id = TraceNodeId(self.trace.nodes.len());
        self.trace.nodes.push(TraceNode {
            origin,
            function,
            root,
            state,
            sites,
        });
        self.queue.push_back(id);
    }

    fn handled(
        &mut self,
        origin: TrackedOrigin,
        node: Option<TraceNodeId>,
        site: TerminationSite,
        termination: TrackedTermination,
    ) {
        self.trace.handled.push(HandledTrace {
            origin,
            node,
            site,
            termination,
        });
        self.trace.outcomes.push(TraceOutcome::Handled(origin));
    }

    fn escaped(&mut self, origin: TrackedOrigin, node: TraceNodeId) {
        self.trace.escaped.push((origin, node));
        self.trace.outcomes.push(TraceOutcome::Escaped(origin));
    }

    fn unknown_boundary(
        &mut self,
        origin: TrackedOrigin,
        node: TraceNodeId,
        boundary: UnknownBoundary,
    ) {
        let current = &self.trace.nodes[node.index()];
        self.trace.unknown.push(UnknownTrace {
            origin,
            node: Some(node),
            function: current.function(),
            state: current.state().clone(),
            boundary: boundary.clone(),
        });
        self.trace
            .outcomes
            .push(TraceOutcome::Unknown { origin, boundary });
    }
}

fn provenance(state: &TrackedState) -> &crate::effects::provenance::EffectProvenance {
    match state {
        TrackedState::Concrete(state) => state.provenance(),
        TrackedState::Obligation(state) => state.provenance(),
    }
}
