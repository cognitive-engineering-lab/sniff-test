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

use super::routes::{EdgeScope, RootRoutes};
use super::{
    EffectTrace, FunctionId, HandledTrace, InvocationId, PropagatedSite, Propagation,
    PropagationSites, TerminationSite, TraceNode, TraceNodeId, TraceParent, UnknownBoundary,
    UnknownTrace,
};

/// How arrivals at the same propagation position are combined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PathTracking {
    /// Merge arrivals that share origin, function, state, and diagnostic sites.
    #[default]
    Merged,
    /// Keep every simple execution path: a path never revisits a function.
    Explain,
}

/// Propagation options. The default merges paths and seeds every origin.
#[derive(Clone, Copy, Debug, Default)]
pub struct TraceMode<'o> {
    pub paths: PathTracking,
    /// When set, only these origins are seeded.
    pub origins: Option<&'o FxHashSet<TrackedOrigin>>,
}

/// Propagate one effect along the routes discovered from the report roots.
#[must_use]
pub fn trace_effect(
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, ConcreteEffect<'_>>,
    effect: &EffectKey,
    routes: &RootRoutes<'_>,
) -> EffectTrace {
    trace_effect_with(graph, tracked, effect, routes, TraceMode::default())
}

/// Propagate one effect with explicit path tracking and origin selection.
#[must_use]
pub fn trace_effect_with(
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, ConcreteEffect<'_>>,
    effect: &EffectKey,
    routes: &RootRoutes<'_>,
    mode: TraceMode<'_>,
) -> EffectTrace {
    let measure = std::env::var_os("SNIFF_PROPAGATION_STATS").is_some();
    let start = measure.then(std::time::Instant::now);
    let mut tracer = Tracer {
        graph,
        tracked,
        effect,
        routes,
        mode,
        trace: EffectTrace::default(),
        queue: VecDeque::new(),
        seen: FxHashSet::default(),
        transitions: TransitionCache::default(),
    };
    tracer.seed_occurrences();
    while let Some(node) = tracer.queue.pop_front() {
        tracer.step_to_callers(node);
    }
    if let Some(start) = start {
        eprintln!(
            "sniff-propagation {} {} {}",
            start.elapsed().as_nanos(),
            tracer.trace.expanded_hops,
            tracer.trace.nodes.len()
        );
    }
    tracer.trace
}

#[derive(PartialEq, Eq, Hash)]
struct Position {
    origin: TrackedOrigin,
    function: FunctionId,
    state: *const TrackedState,
    source: Option<PropagatedSite>,
    justification: Option<ConcreteSource>,
}

enum SeedSite {
    Operation(ConcreteSource),
    DocumentedCall {
        contract: crate::effects::obligation::ContractId,
        site: PropagatedSite,
    },
}

impl SeedSite {
    const fn origin(&self) -> TrackedOrigin {
        match *self {
            Self::Operation(source) => TrackedOrigin::Concrete(source),
            Self::DocumentedCall { contract, site } => TrackedOrigin::DocumentedInvocation {
                contract,
                invocation: site.edge,
            },
        }
    }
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
        effect: &EffectKey,
        state: &Arc<TrackedState>,
        site: PropagatedSite,
    ) -> Propagation<CachedTransition> {
        let key = (Arc::as_ptr(state), site);
        if let Some(next) = self.transitions.get(&key) {
            return next.clone();
        }
        let next = tracker
            .propagate(boundaries, effect, state, site)
            .map(|transition| self.intern_transition(transition));
        self.transitions.insert(key, next.clone());
        next
    }

    fn intern_transition(&mut self, transition: TraceTransition) -> CachedTransition {
        CachedTransition {
            state: self.intern(transition.state),
            markers: transition.markers,
            accepts_marker: transition.accepts_marker,
        }
    }
}

#[derive(Clone)]
struct CachedTransition {
    accepts_marker: bool,
    state: Arc<TrackedState>,
    markers: Vec<AnnotationId>,
}

struct Tracer<'t, 'e, 'a, 'c> {
    graph: &'t InvocationGraph,
    tracked: &'t TrackedEffect<'e, 'a, ConcreteEffect<'c>>,
    effect: &'t EffectKey,
    routes: &'t RootRoutes<'t>,
    mode: TraceMode<'t>,
    trace: EffectTrace,
    queue: VecDeque<TraceNodeId>,
    seen: FxHashSet<Position>,
    transitions: TransitionCache,
}

impl Tracer<'_, '_, '_, '_> {
    fn selects(&self, origin: &TrackedOrigin) -> bool {
        self.mode
            .origins
            .is_none_or(|origins| origins.contains(origin))
    }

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
                    .filter(|&(edge, caller)| {
                        graph.invocation(edge).provenance().shim.is_some()
                            || obligations.caller_selected(caller)
                    })
                    .map(move |(edge, caller)| {
                        let site = PropagatedSite { edge, target };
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
            if self.selects(&seed.origin.origin()) {
                self.start(seed);
            }
        }
    }

    fn start(&mut self, seed: super::EffectSeed<SeedSite, TrackedState>) {
        let mut state = seed.state;
        let tracker = self.tracked.obligations();
        let mut sites = PropagationSites::default();
        let origin = seed.origin.origin();
        let initial_call = match seed.origin {
            SeedSite::Operation(source) => {
                if let Some(reason) = self
                    .tracked
                    .concrete()
                    .source_termination(tracker, &mut state, source)
                {
                    self.handled(origin, None, TerminationSite::Source(origin), reason);
                    return;
                }
                if state
                    .provenance()
                    .allows(self.graph, EvidenceContext::SourceComment)
                    && self.graph.local_marker_range(source).is_some()
                {
                    sites.justification = Some(source);
                }
                None
            }
            SeedSite::DocumentedCall { site, .. } => {
                if self.stop_ignored_invocation(origin, None, site) {
                    return;
                }
                // The call is the source in this caller. Apply its evidence once,
                // without entering the caller as an additional propagation hop.
                let transition = tracker.apply_call(self.effect, state, site.edge);
                state = transition.state;
                state.track_callback_supplier(self.graph, site);
                Some((site, transition.markers, transition.accepts_marker))
            }
        };
        let state = self.transitions.intern(state);
        if let Some((site, markers, accepts_marker)) = initial_call {
            self.trace.expanded_hops += 1;
            self.record_markers(
                site.edge,
                site,
                &markers,
                MarkerContext::OriginatingCall {
                    target: site.target,
                },
            );
            if self.stop_at_call(origin, None, site, &state) {
                return;
            }
            sites = self.propagate_sites(sites, site, state.scope(), accepts_marker);
        }
        self.enqueue(origin, seed.owner, state, sites, None);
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
                call: Some(self.graph.invocation(site.edge).edge().id),
                source_invocation,
                source_call: Some(self.graph.invocation(source_invocation).edge().id),
                context,
            });
        }
    }

    fn function_stop(
        &self,
        function: FunctionId,
        state: &TrackedState,
    ) -> Option<TrackedTermination> {
        if self
            .tracked
            .obligations()
            .boundary_contract(function, self.effect)
            .is_some()
            && state
                .provenance()
                .allows(self.graph, EvidenceContext::ContractBoundary)
        {
            return Some(TrackedTermination::ContractBoundary);
        }
        if self.tracked.boundaries().is_ignored_function(function) {
            return Some(TrackedTermination::IgnoredBoundary);
        }
        self.tracked
            .boundaries()
            .is_trusted_on_path(self.graph, function, state.provenance())
            .then_some(TrackedTermination::TrustedBoundary)
    }

    fn step_to_callers(&mut self, node: TraceNodeId) {
        let routes = self.routes;
        let current = &self.trace.nodes[node.index()];
        let (origin, function) = (*current.origin(), current.function());
        let scope = current.state().scope();
        let mut parents = routes.parents(function, scope).peekable();
        if parents.peek().is_none() && !routes.is_root(function) {
            self.trace.escaped.push((origin, node));
        }
        for (edge, _) in parents {
            self.step(node, edge);
        }
    }

    fn step(&mut self, node: TraceNodeId, edge: InvocationId) {
        let current = &self.trace.nodes[node.index()];
        let (origin, function, sites) = (*current.origin(), current.function(), current.sites);
        self.trace.expanded_hops += 1;
        let site = PropagatedSite {
            edge,
            target: function,
        };
        if self.stop_ignored_invocation(origin, Some(node), site) {
            return;
        }
        match self.transitions.propagate(
            self.tracked.obligations(),
            self.tracked.boundaries(),
            self.effect,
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
                    let sites = self.propagate_sites(
                        sites,
                        site,
                        transition.state.scope(),
                        transition.accepts_marker,
                    );
                    self.enqueue(
                        origin,
                        self.graph.caller(edge),
                        transition.state,
                        sites,
                        Some(TraceParent { node, edge }),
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
                    call: Some(self.graph.invocation(site.edge).edge().id),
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
        accepts_marker: bool,
    ) -> PropagationSites {
        let candidate = ConcreteSource::Invocation {
            invocation: site.edge,
        };
        if sites.justification.is_none()
            && accepts_marker
            && self.graph.local_marker_range(candidate).is_some()
        {
            sites.justification = Some(candidate);
        }
        if scope == EdgeScope::Signature {
            sites.source.get_or_insert(site);
        }
        sites.sink = Some(site);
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
                call: Some(self.graph.invocation(site.edge).edge().id),
            },
            TrackedTermination::IgnoredBoundary,
        );
        true
    }

    fn enqueue(
        &mut self,
        origin: TrackedOrigin,
        function: FunctionId,
        state: Arc<TrackedState>,
        mut sites: PropagationSites,
        parent: Option<TraceParent>,
    ) {
        let is_root = self.routes.is_root(function);
        let position = Position {
            origin,
            function,
            state: Arc::as_ptr(&state),
            source: sites.source,
            justification: sites.justification,
        };
        let first_visit = match self.mode.paths {
            PathTracking::Merged => self.seen.insert(position),
            PathTracking::Explain => {
                // Contract variants sharing an ID seed identical positions;
                // start each once so every path is listed once.
                let repeated = match parent {
                    Some(parent) => self.on_path(parent.node, function),
                    None => !self.seen.insert(position),
                };
                if repeated {
                    return;
                }
                true
            }
        };
        if !is_root {
            if !first_visit {
                return;
            }
            sites.sink = None;
        }
        let id = TraceNodeId(self.trace.nodes.len());
        let termination = self.function_stop(function, &state);
        self.trace.nodes.push(TraceNode {
            origin,
            function,
            state,
            sites,
            parent,
        });
        if let Some(reason) = termination {
            self.handled(
                origin,
                Some(id),
                TerminationSite::Function(function),
                reason,
            );
        } else if is_root {
            // Each incoming call is reportable even when this state has
            // already propagated to the root's callers.
            self.trace.escaped.push((origin, id));
        }
        if first_visit && termination.is_none() {
            self.queue.push_back(id);
        }
    }

    /// Whether `function` already occurs on the path ending at `node`.
    fn on_path(&self, node: TraceNodeId, function: FunctionId) -> bool {
        let mut current = Some(node);
        while let Some(id) = current {
            let node = &self.trace.nodes[id.index()];
            if node.function == function {
                return true;
            }
            current = node.parent.map(|parent| parent.node);
        }
        false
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
