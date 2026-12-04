//! Fixed-point propagation of concrete operations and documented call occurrences.
//! Both stop at eligible function contracts. Each call to that function independently
//! introduces its own obligation in the caller's defining crate.

use std::collections::VecDeque;
use std::sync::Arc;

use rustc_data_structures::fx::{FxHashMap, FxHashSet};

use crate::annotations::AnnotationId;
use crate::artifact::EffectKey;
use crate::compiler::invocations::InvocationGraph;
use crate::effects::concrete::{ConcreteEffect, ConcreteSource};
use crate::effects::obligation::{
    MarkerContext, ObligationMarkerUse, ObligationTracker, TraceTransition, TrackedEffect,
    TrackedOrigin, TrackedState, TrackedTermination,
};
use crate::effects::provenance::EvidenceContext;

use super::routes::{EdgeScope, RootRoutes, SiteRoutes};
use super::{
    EffectTrace, FunctionId, HandledTrace, InvocationId, PropagatedSite, Propagation,
    PropagationSites, TerminationSite, TraceNode, TraceNodeId, UnknownBoundary, UnknownTrace,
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
        transitions: TransitionCache::default(),
    };
    tracer.seed_occurrences();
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
    state: *const TrackedState,
    sites: PropagationSites,
}

enum SeedSite {
    Operation(ConcreteSource),
    DocumentedCall {
        contract: crate::effects::obligation::ContractId,
        site: PropagatedSite,
    },
}

/// Scoped to one graph and effect policy. An interned allocation's address
/// identifies its full state for the lifetime of this cache.
#[derive(Default)]
struct TransitionCache {
    states: FxHashSet<Arc<TrackedState>>,
    transitions: FxHashMap<(*const TrackedState, PropagatedSite), Propagation<CachedTransition>>,
}

impl TransitionCache {
    fn intern(&mut self, state: TrackedState) -> Arc<TrackedState> {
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
        boundaries: &crate::effects::boundaries::EffectBoundaries,
        state: &Arc<TrackedState>,
        site: PropagatedSite,
    ) -> Propagation<CachedTransition> {
        let key = (Arc::as_ptr(state), site);
        if let Some(next) = self.transitions.get(&key) {
            return next.clone();
        }
        let next = tracker
            .propagate(boundaries, state, site.edge, site.call)
            .map(|transition| self.intern_transition(transition));
        self.transitions.insert(key, next.clone());
        next
    }

    fn intern_transition(&mut self, transition: TraceTransition) -> CachedTransition {
        CachedTransition {
            state: self.intern(transition.state),
            markers: transition.markers,
        }
    }
}

#[derive(Clone)]
struct CachedTransition {
    state: Arc<TrackedState>,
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
    transitions: TransitionCache,
}

impl Tracer<'_, '_, '_, '_> {
    fn seed_occurrences(&mut self) {
        let routes = self.routes;
        let graph = self.graph;
        let obligations = self.tracked.obligations();
        let operations = self
            .tracked
            .concrete()
            .sources()
            .filter(|seed| routes.admits(seed.owner, EdgeScope::Body))
            .map(|seed| {
                super::EffectSeed::new(SeedSite::Operation(seed.origin), seed.owner, seed.state)
            });
        let calls = obligations
            .contract_sites(self.effect)
            .flat_map(|(contract, target)| {
                routes
                    .parents(target, EdgeScope::Signature)
                    .filter(|&(_, caller)| obligations.caller_selected(caller))
                    .map(move |(edge, caller)| {
                        let site = PropagatedSite {
                            edge,
                            target,
                            call: Some(graph.invocation(edge).edge().id),
                        };
                        super::EffectSeed::new(
                            SeedSite::DocumentedCall {
                                contract: contract.id(),
                                site,
                            },
                            caller,
                            TrackedState::documented(graph, contract, caller),
                        )
                    })
            });
        for seed in operations.chain(calls) {
            self.start(seed);
        }
    }

    fn start(&mut self, seed: super::EffectSeed<SeedSite, TrackedState>) {
        let mut state = seed.state;
        let tracker = self.tracked.obligations();
        let (origin, initial_call) = match seed.origin {
            SeedSite::Operation(source) => {
                let origin = TrackedOrigin::Concrete(source);
                if let Some(reason) = self
                    .tracked
                    .concrete()
                    .source_termination(tracker, &mut state, source)
                {
                    self.handled(origin, None, TerminationSite::Source(origin), reason);
                    return;
                }
                (origin, None)
            }
            SeedSite::DocumentedCall { contract, site } => {
                let origin = TrackedOrigin::DocumentedInvocation {
                    contract,
                    invocation: site.edge,
                };
                if self.stop_ignored_invocation(origin, None, site) {
                    return;
                }
                // The call is the source in this caller. Apply its evidence once,
                // without entering the caller as an additional propagation hop.
                let transition = tracker.apply_call(state, site.edge, site.call);
                state = transition.state;
                (origin, Some((site, transition.markers)))
            }
        };
        let state = self.transitions.intern(state);
        let routes = self.routes;
        for root in routes.roots_for(seed.owner, EdgeScope::Body) {
            let mut sites = PropagationSites::default();
            if let Some((site, markers)) = &initial_call {
                self.expanded += 1;
                self.record_markers(
                    site.edge,
                    *site,
                    markers,
                    MarkerContext::OriginatingCall {
                        target: site.target,
                        root: routes.root_alias(root),
                    },
                );
                if self.stop_at_call(origin, None, *site, &state) {
                    continue;
                }
                sites = self.propagate_sites(sites, *site, state.scope());
            }
            self.enqueue(origin, (seed.owner, root), Arc::clone(&state), sites);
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
        let function = current.function();
        if self.tracked.boundaries().is_ignored_function(function) {
            return Some(TrackedTermination::IgnoredBoundary);
        }
        self.tracked
            .boundaries()
            .is_trusted_on_path(self.graph, function, current.state().provenance())
            .then_some(TrackedTermination::TrustedBoundary)
    }

    fn step_to_callers(&mut self, node: TraceNodeId) {
        let routes = self.routes;
        let current = &self.trace.nodes[node.index()];
        let (origin, function, root) = (*current.origin(), current.function(), current.root);
        let scope = current.state().scope();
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
        if self.stop_ignored_invocation(origin, Some(node), site) {
            return;
        }
        match self.transitions.propagate(
            self.tracked.obligations(),
            self.tracked.boundaries(),
            &self.trace.nodes[node.index()].state,
            site,
        ) {
            Propagation::Follow(transition) => {
                if let TrackedOrigin::DocumentedInvocation { invocation, .. } = origin {
                    self.record_markers(
                        invocation,
                        site,
                        &transition.markers,
                        MarkerContext::Node(node),
                    );
                }
                if !self.stop_at_call(origin, Some(node), site, &transition.state) {
                    let sites = self.propagate_sites(sites, site, transition.state.scope());
                    self.enqueue(
                        origin,
                        (self.graph.caller(edge), root),
                        transition.state,
                        sites,
                    );
                }
            }
            Propagation::Ignore => {}
            Propagation::Unknown(boundary) => self.unknown_boundary(origin, node, boundary),
        }
    }

    fn stop_at_call(
        &mut self,
        origin: TrackedOrigin,
        previous: Option<TraceNodeId>,
        site: PropagatedSite,
        state: &TrackedState,
    ) -> bool {
        if let Some(termination) = state.termination() {
            self.handled(
                origin,
                previous,
                TerminationSite::Invocation {
                    invocation: site.edge,
                    call: site.call,
                },
                termination,
            );
            return true;
        }
        false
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

    fn stop_ignored_invocation(
        &mut self,
        origin: TrackedOrigin,
        previous: Option<TraceNodeId>,
        site: PropagatedSite,
    ) -> bool {
        if !self.tracked.boundaries().is_ignored_invocation(site.edge) {
            return false;
        }
        self.handled(
            origin,
            previous,
            TerminationSite::Invocation {
                invocation: site.edge,
                call: site.call,
            },
            TrackedTermination::IgnoredBoundary,
        );
        true
    }

    fn enqueue(
        &mut self,
        origin: TrackedOrigin,
        (function, root): (FunctionId, usize),
        state: Arc<TrackedState>,
        mut sites: PropagationSites,
    ) {
        self.site_routes.retain(root, function, &mut sites);
        if !self.seen.insert(Position {
            origin,
            function,
            root,
            state: Arc::as_ptr(&state),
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
            state: Arc::clone(&current.state),
            boundary,
        });
    }
}
