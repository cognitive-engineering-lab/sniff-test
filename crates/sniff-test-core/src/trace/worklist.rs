//! Fixed-point propagation of concrete operations and documented call occurrences.
//! Both stop at eligible function contracts. Each call to that function independently
//! introduces its own obligation in the caller's defining crate.

use std::collections::VecDeque;
use std::sync::Arc;

use rustc_data_structures::fx::{FxHashMap, FxHashSet};

use crate::annotations::AnnotationId;
use crate::artifact::EffectKey;
use crate::compiler::invocations::InvocationGraph;
use crate::effects::concrete::{ConcreteEffect, ConcreteEffectState};
use crate::effects::obligation::{
    MarkerContext, ObligationMarkerUse, ObligationState, ObligationTracker, ObligationTransition,
    TrackedEffect, TrackedOrigin, TrackedState, TrackedTermination,
};
use crate::effects::provenance::EvidenceContext;

use super::routes::{EdgeScope, RootRoutes, SiteRoutes};
use super::{
    EffectTrace, FunctionId, HandledTrace, InvocationId, PropagatedSite, Propagation,
    PropagationSites, TerminationSite, TraceNode, TraceNodeId, TraceSite, UnknownBoundary,
    UnknownTrace,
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

impl StateIdentity {
    fn of(state: &TrackedState) -> Self {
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
    transitions: FxHashMap<(*const ObligationState, PropagatedSite), Propagation<CachedTransition>>,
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

    fn propagate(
        &mut self,
        tracker: &ObligationTracker<'_>,
        state: &Arc<ObligationState>,
        site: PropagatedSite,
    ) -> Propagation<CachedTransition> {
        let key = (Arc::as_ptr(state), site);
        if let Some(next) = self.transitions.get(&key) {
            return next.clone();
        }
        let next = tracker
            .propagate(state, site.edge, site.call)
            .map(|transition| self.intern_transition(transition));
        self.transitions.insert(key, next.clone());
        next
    }

    fn intern_transition(&mut self, transition: ObligationTransition) -> CachedTransition {
        CachedTransition {
            state: self.intern(transition.state),
            markers: transition.markers,
        }
    }
}

#[derive(Clone)]
struct CachedTransition {
    state: Arc<ObligationState>,
    markers: Vec<AnnotationId>,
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
        for (contract, target) in obligations.contract_sites(self.effect) {
            for (edge, caller) in routes.parents(target, EdgeScope::Signature) {
                if !obligations.caller_selected(caller) {
                    continue;
                }
                let site = PropagatedSite {
                    edge,
                    target,
                    call: Some(self.graph.invocation(edge).edge().id),
                };
                let Some(result) = obligations.start_invocation(contract, edge, site.call) else {
                    continue;
                };
                let result = self.obligations.intern_transition(result);
                let origin = TrackedOrigin::DocumentedInvocation {
                    contract: contract.id(),
                    invocation: edge,
                };
                for root in routes.roots_for(caller, EdgeScope::Body) {
                    self.expanded += 1;
                    self.record_markers(
                        edge,
                        site,
                        &result.markers,
                        MarkerContext::OriginatingCall {
                            target,
                            root: routes.root_alias(root),
                        },
                    );
                    self.follow(
                        origin,
                        root,
                        None,
                        PropagationSites::default(),
                        site,
                        TrackedState::Obligation(Arc::clone(&result.state)),
                    );
                }
            }
        }
    }

    fn record_markers(
        &mut self,
        source_invocation: InvocationId,
        site: PropagatedSite,
        markers: &[AnnotationId],
        context: MarkerContext,
    ) {
        for &annotation in markers {
            self.trace.obligation_markers.push(ObligationMarkerUse {
                annotation,
                invocation: site.edge,
                call: site.call,
                source_invocation,
                source_call: Some(self.graph.invocation(source_invocation).edge().id),
                context,
            });
        }
    }

    fn visit(&mut self, node: TraceNodeId) {
        let current = &self.trace.nodes[node.index()];
        let (origin, function) = (*current.origin(), current.function());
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
            && current
                .state()
                .provenance()
                .allows(self.graph, EvidenceContext::ContractBoundary)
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
        (self.tracked.concrete().is_trusted_function(function)
            && current
                .state()
                .provenance()
                .allows(self.graph, EvidenceContext::TrustedBoundary { function }))
        .then(|| TrackedTermination::trusted_boundary(current.state()))
    }

    fn step_to_callers(&mut self, node: TraceNodeId) {
        let routes = self.routes;
        let current = &self.trace.nodes[node.index()];
        let (origin, function, root) = (*current.origin(), current.function(), current.root);
        let scope = scope(current.state());
        let mut parents = routes.parents_for(function, scope, root).peekable();
        if routes.is_root(function, root) || parents.peek().is_none() {
            self.trace.escaped.push((origin, node));
            return;
        }
        for (edge, _) in parents {
            self.step(node, edge);
        }
    }

    fn step(&mut self, node: TraceNodeId, edge: InvocationId) {
        let call = Some(self.graph.invocation(edge).edge().id);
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
        let result = match current.state() {
            TrackedState::Concrete(state) => self
                .tracked
                .concrete()
                .propagate(state, edge, call)
                .map(TrackedState::Concrete),
            TrackedState::Obligation(state) => self
                .obligations
                .propagate(self.tracked.obligations(), state, site)
                .map(|transition| {
                    let TrackedOrigin::DocumentedInvocation { invocation, .. } = origin else {
                        unreachable!()
                    };
                    self.record_markers(
                        invocation,
                        site,
                        &transition.markers,
                        MarkerContext::Node(node),
                    );
                    TrackedState::Obligation(transition.state)
                }),
        };
        match result {
            Propagation::Follow(next) => self.follow(origin, root, Some(node), sites, site, next),
            Propagation::Ignore => {}
            Propagation::Unknown(boundary) => self.unknown_boundary(origin, node, boundary),
        }
    }

    fn follow(
        &mut self,
        origin: TrackedOrigin,
        root: usize,
        previous: Option<TraceNodeId>,
        sites: PropagationSites,
        site: PropagatedSite,
        next: TrackedState,
    ) {
        if let Some(termination) = self.invocation_termination(&next, site.edge) {
            self.handled(
                origin,
                previous,
                TerminationSite::Invocation {
                    invocation: site.edge,
                    call: site.call,
                },
                termination,
            );
            return;
        }
        let sites = self.propagate_sites(sites, site, scope(&next));
        self.enqueue(origin, (self.graph.caller(site.edge), root), next, sites);
    }

    fn propagate_sites(
        &self,
        mut sites: PropagationSites,
        site: PropagatedSite,
        scope: EdgeScope,
    ) -> PropagationSites {
        let edge = site.edge;
        let signature = scope == EdgeScope::Signature;
        if signature {
            sites.source.get_or_insert(site);
        }
        let call = self.graph.invocation(edge).edge();
        if self.can_contain.is_some_and(|check| {
            check(self.graph.stable_function(self.graph.caller(edge)), call.id)
        }) {
            sites.containment = Some(site);
        }
        sites.anchor = Some(site);
        if signature {
            sites.diagnostic_source.get_or_insert(site);
        }
        sites
    }

    fn invocation_termination(
        &self,
        state: &TrackedState,
        invocation: InvocationId,
    ) -> Option<TrackedTermination> {
        match state {
            TrackedState::Concrete(state) => self
                .tracked
                .concrete()
                .terminate(state, TraceSite::Invocation(invocation))
                .map(TrackedTermination::Concrete),
            TrackedState::Obligation(state) => {
                state.termination().map(TrackedTermination::Obligation)
            }
        }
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
            state: StateIdentity::of(&state),
            sites,
        }) {
            return;
        }
        let id = TraceNodeId(self.trace.nodes.len());
        self.trace.nodes.push(TraceNode {
            origin,
            function,
            state,
            root,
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
            boundary,
        });
    }
}

const fn scope(state: &TrackedState) -> EdgeScope {
    match state {
        TrackedState::Concrete(_) => EdgeScope::Body,
        TrackedState::Obligation(_) => EdgeScope::Signature,
    }
}
