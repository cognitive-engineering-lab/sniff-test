//! Fixed-point propagation over the root-reachable invocation graph.
//!
//! Tracing runs in two passes. The concrete pass walks compiler-discovered
//! sources backward along body edges until each is handled, escapes, or
//! reaches a function with a documented contract, where it hands off to that
//! contract. The documentation pass then walks contract obligations backward
//! along signature edges. Handed-off and independently documented contracts
//! are seeded through the same entry point, [`Tracer::seed_documentation`].

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use rustc_data_structures::fx::{FxHashMap, FxHashSet};

use crate::artifact::EffectKey;
use crate::compiler::invocations::InvocationGraph;
use crate::effects::concrete::{
    ConcreteEffect, ConcreteEffectState, ConcreteSource, ConcreteTermination,
};
use crate::effects::obligation::{
    ContractId, ObligationState, ObligationTermination, TrackedEffect, TrackedOrigin, TrackedState,
    TrackedTermination,
};
use crate::effects::provenance::EvidenceContext;

use super::routes::{EdgeScope, RootRoutes, SiteRoutes};
use super::{
    EffectTrace, FunctionId, HandledTrace, InvocationId, PropagatedSite, Propagation,
    PropagationEdge, PropagationSites, TerminationSite, TraceNode, TraceNodeId, TraceOutcome,
    TraceSite, UnknownBoundary, UnknownTrace,
};

pub type DomainTrace = EffectTrace<
    TrackedOrigin<ConcreteSource>,
    TrackedState<ConcreteEffectState>,
    TrackedTermination<ConcreteTermination>,
>;

type Origin = TrackedOrigin<ConcreteSource>;
type State = TrackedState<ConcreteEffectState>;
type Termination = TrackedTermination<ConcreteTermination>;

/// Propagate one effect along the routes discovered from the report roots.
#[must_use]
pub fn trace_effect(
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, ConcreteEffect<'_>>,
    effect: &EffectKey,
    routes: &RootRoutes<'_>,
    can_contain: Option<&super::ContainmentCheck<'_>>,
) -> DomainTrace {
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
        trace: DomainTrace::default(),
        concrete_queue: VecDeque::new(),
        documentation_queue: VecDeque::new(),
        seen: FxHashSet::default(),
        obligations: ObligationCache::default(),
        reached: BTreeSet::new(),
    };
    tracer.concrete_pass();
    tracer.documentation_pass();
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

/// A documented contract obligation entering the documentation pass.
#[derive(Clone, Copy)]
struct DocumentationSeed {
    contract: ContractId,
    function: FunctionId,
    /// An obligation handoff retains its provenance and report root.
    handoff_from: Option<TraceNodeId>,
}

#[derive(PartialEq, Eq, Hash)]
struct Position {
    origin: Origin,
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

impl From<&State> for StateIdentity {
    fn from(state: &State) -> Self {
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
        FxHashMap<(*const ObligationState, PropagationEdge), Propagation<Arc<ObligationState>>>,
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
    trace: DomainTrace,
    concrete_queue: VecDeque<TraceNodeId>,
    documentation_queue: VecDeque<TraceNodeId>,
    seen: FxHashSet<Position>,
    obligations: ObligationCache,
    reached: BTreeSet<(ContractId, FunctionId, usize)>,
}

impl Tracer<'_, '_, '_, '_> {
    fn concrete_pass(&mut self) {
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
                    if let Some(node) = self.add_node(
                        origin,
                        (seed.owner, root),
                        TrackedState::Concrete(seed.state.clone()),
                        PropagationSites::default(),
                    ) {
                        self.concrete_queue.push_back(node);
                    }
                }
            }
        }
        while let Some(node) = self.concrete_queue.pop_front() {
            self.visit(node);
        }
    }

    /// Drains contracts handed off by the concrete pass, then seeds each
    /// independently documented contract that no handoff reached.
    fn documentation_pass(&mut self) {
        self.drain_documentation();
        for (contract, function) in self.independent_sites() {
            if !self.routes.admits(function, EdgeScope::Signature) {
                continue;
            }
            self.seed_documentation(DocumentationSeed {
                contract,
                function,
                handoff_from: None,
            });
            self.drain_documentation();
        }
    }

    fn drain_documentation(&mut self) {
        while let Some(node) = self.documentation_queue.pop_front() {
            self.visit(node);
        }
    }

    /// Contract sites ordered by how many other contract sites are upstream.
    fn independent_sites(&self) -> Vec<(ContractId, FunctionId)> {
        let mut sites = self
            .tracked
            .obligations()
            .contract_sites(self.effect, self.routes)
            .collect::<Vec<_>>();
        if sites.len() > 1 {
            let mut upstream = UpstreamCounts::new(
                self.graph.function_count(),
                sites.iter().map(|&(_, function)| function),
            );
            sites.sort_by_cached_key(|&(_, function)| {
                std::cmp::Reverse(upstream.count(self.graph, function))
            });
        }
        sites
    }

    /// The only constructor of obligation nodes.
    fn seed_documentation(&mut self, seed: DocumentationSeed) {
        let DocumentationSeed {
            contract,
            function,
            handoff_from,
        } = seed;
        if !self
            .tracked
            .obligations()
            .source_site_allowed(contract, function, self.routes)
        {
            return;
        }
        let inherited = handoff_from.and_then(|parent| {
            self.trace.nodes[parent.index()]
                .state()
                .obligation()
                .map(|state| state.provenance().clone())
        });
        let independent = handoff_from.is_none();
        let inherited_root = handoff_from.map(|node| self.trace.nodes[node.index()].root);
        let roots = self
            .routes
            .roots_for(function, EdgeScope::Signature)
            .filter(|root| inherited_root.is_none_or(|inherited| inherited == *root));
        let Some(seed) = self
            .tracked
            .obligations()
            .seed_at(contract, function, inherited)
        else {
            return;
        };
        let state = self.obligations.intern(seed.state);
        for root in roots {
            if independent && self.reached.contains(&(contract, function, root)) {
                continue;
            }
            self.reached.insert((contract, function, root));
            if let Some(node) = self.add_node(
                TrackedOrigin::Contract(contract),
                (function, root),
                TrackedState::Obligation(Arc::clone(&state)),
                PropagationSites::default(),
            ) {
                self.documentation_queue.push_back(node);
            }
        }
    }

    fn visit(&mut self, node: TraceNodeId) {
        let current = &self.trace.nodes[node.index()];
        let (origin, function) = (*current.origin(), current.function());
        if let Some((termination, handoff)) = self.function_stop(node) {
            self.handled(
                origin,
                Some(node),
                TerminationSite::Function(function),
                termination,
            );
            if let Some(contract) = handoff {
                self.seed_documentation(DocumentationSeed {
                    contract,
                    function,
                    handoff_from: Some(node),
                });
            }
            return;
        }
        if self.tracked.concrete().is_trusted_function(function) && self.trust_stop(node) {
            self.trusted(node);
            return;
        }
        self.step_to_callers(node);
    }

    /// Whether `node` stops at its function, and the contract it hands off
    /// to there. A contract boundary takes any path except an obligation
    /// still at its own contract's function.
    fn function_stop(&self, node: TraceNodeId) -> Option<(Termination, Option<ContractId>)> {
        let current = &self.trace.nodes[node.index()];
        let function = current.function();
        let boundary = self
            .tracked
            .obligations()
            .boundary_contract(function, self.effect);
        match current.state() {
            TrackedState::Concrete(state) => {
                if let Some(contract) = boundary
                    && state
                        .provenance()
                        .allows(self.graph, EvidenceContext::ContractBoundary)
                {
                    return Some((TrackedTermination::ContractBoundary, Some(contract)));
                }
                self.tracked
                    .concrete()
                    .terminate(state, TraceSite::Function(function))
                    .map(|termination| (TrackedTermination::Concrete(termination), None))
            }
            TrackedState::Obligation(state) => {
                if let Some(contract) = boundary
                    && state
                        .provenance()
                        .allows(self.graph, EvidenceContext::ContractBoundary)
                    && (state.contract() != contract || state.crossed_invocation())
                {
                    return Some((
                        TrackedTermination::Obligation(ObligationTermination::ContractBoundary),
                        Some(contract),
                    ));
                }
                self.tracked
                    .obligations()
                    .terminate(state, TraceSite::Function(function))
                    .map(|termination| (TrackedTermination::Obligation(termination), None))
            }
        }
    }

    fn step_to_callers(&mut self, node: TraceNodeId) {
        let routes = self.routes;
        let current = &self.trace.nodes[node.index()];
        let (origin, function, root, sites) = (
            *current.origin(),
            current.function(),
            current.root,
            current.sites,
        );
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
            self.expanded += 1;
            match self.propagate(node, edge) {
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
                        self.trace.obligation_invocations.push((node, invocation));
                    }
                    if let Some((invocation, termination)) =
                        self.invocation_termination(&next, edge)
                    {
                        self.handled(
                            origin,
                            Some(node),
                            TerminationSite::Invocation(invocation),
                            termination,
                        );
                        continue;
                    }
                    let next_sites = self.propagate_sites(sites, edge, function, scope);
                    if let Some(child) = self.add_node(origin, (parent, root), next, next_sites) {
                        match self.trace.nodes[child.index()].state() {
                            TrackedState::Concrete(_) => self.concrete_queue.push_back(child),
                            TrackedState::Obligation(_) => {
                                self.documentation_queue.push_back(child)
                            }
                        }
                    }
                }
                Propagation::Ignore => {}
                Propagation::Unknown(boundary) => self.unknown_boundary(origin, node, boundary),
            }
        }
    }

    fn propagate_sites(
        &self,
        mut sites: PropagationSites,
        edge: PropagationEdge,
        target: FunctionId,
        scope: EdgeScope,
    ) -> PropagationSites {
        let site = PropagatedSite { edge, target };
        if let PropagationEdge::Invocation(invocation) = edge {
            if scope == EdgeScope::Signature {
                sites.source.get_or_insert(site);
            }
            if let Some(call) = self.graph.source_edge(invocation, target) {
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

    /// A trusted function exports its own public contract.
    fn trust_stop(&self, node: TraceNodeId) -> bool {
        let current = &self.trace.nodes[node.index()];
        if let TrackedState::Obligation(state) = current.state()
            && !state.crossed_invocation()
            && self
                .tracked
                .obligations()
                .boundary_contract(current.function(), self.effect)
                == Some(state.contract())
        {
            return false;
        }
        provenance(current.state()).allows(
            self.graph,
            EvidenceContext::TrustedBoundary {
                function: current.function(),
            },
        )
    }

    fn trusted(&mut self, node: TraceNodeId) {
        let current = &self.trace.nodes[node.index()];
        let termination = match current.state() {
            TrackedState::Concrete(_) => {
                TrackedTermination::Concrete(ConcreteTermination::TrustedBoundary)
            }
            TrackedState::Obligation(_) => {
                TrackedTermination::Obligation(ObligationTermination::TrustedBoundary)
            }
        };
        self.handled(
            *current.origin(),
            Some(node),
            TerminationSite::Function(current.function()),
            termination,
        );
    }

    fn propagate(&mut self, node: TraceNodeId, edge: PropagationEdge) -> Propagation<State> {
        match self.trace.nodes[node.index()].state() {
            TrackedState::Concrete(state) => self
                .tracked
                .concrete()
                .propagate(state, edge)
                .map(TrackedState::Concrete),
            TrackedState::Obligation(state) => {
                let key = (Arc::as_ptr(state), edge);
                if let Some(next) = self.obligations.transitions.get(&key) {
                    return next.clone().map(TrackedState::Obligation);
                }
                let next = self
                    .tracked
                    .obligations()
                    .propagate(state, edge)
                    .map(|next| self.obligations.intern(next));
                self.obligations.transitions.insert(key, next.clone());
                next.map(TrackedState::Obligation)
            }
        }
    }

    fn invocation_termination(
        &self,
        state: &State,
        edge: PropagationEdge,
    ) -> Option<(InvocationId, Termination)> {
        let PropagationEdge::Invocation(invocation) = edge else {
            return None;
        };
        let termination = match state {
            TrackedState::Concrete(state) => self
                .tracked
                .concrete()
                .terminate(state, TraceSite::Invocation(invocation))
                .map(TrackedTermination::Concrete),
            TrackedState::Obligation(state) => self
                .tracked
                .obligations()
                .terminate(state, TraceSite::Invocation(invocation))
                .map(TrackedTermination::Obligation),
        }?;
        Some((invocation, termination))
    }

    fn add_node(
        &mut self,
        origin: Origin,
        (function, root): (FunctionId, usize),
        state: State,
        mut sites: PropagationSites,
    ) -> Option<TraceNodeId> {
        self.site_routes.retain(root, function, &mut sites);
        if !self.seen.insert(Position {
            origin,
            function,
            root,
            state: StateIdentity::from(&state),
            sites,
        }) {
            return None;
        }
        let id = TraceNodeId(self.trace.nodes.len());
        self.trace.nodes.push(TraceNode {
            origin,
            function,
            root,
            state,
            sites,
        });
        Some(id)
    }

    fn handled(
        &mut self,
        origin: Origin,
        node: Option<TraceNodeId>,
        site: TerminationSite<Origin>,
        termination: Termination,
    ) {
        self.trace.handled.push(HandledTrace {
            origin,
            node,
            site,
            termination,
        });
        self.trace.outcomes.push(TraceOutcome::Handled(origin));
    }

    fn escaped(&mut self, origin: Origin, node: TraceNodeId) {
        self.trace.escaped.push((origin, node));
        self.trace.outcomes.push(TraceOutcome::Escaped(origin));
    }

    fn unknown_boundary(&mut self, origin: Origin, node: TraceNodeId, boundary: UnknownBoundary) {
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

/// Scratch storage and owner counts for one effect's independent-seed ordering.
struct UpstreamCounts {
    candidates: Vec<bool>,
    counts: Vec<Option<usize>>,
    visited: Vec<usize>,
    generation: usize,
    pending: Vec<FunctionId>,
}

impl UpstreamCounts {
    fn new(function_count: usize, candidates: impl Iterator<Item = FunctionId>) -> Self {
        let mut membership = vec![false; function_count];
        for candidate in candidates {
            membership[candidate.index()] = true;
        }
        Self {
            candidates: membership,
            counts: vec![None; function_count],
            visited: vec![0; function_count],
            generation: 0,
            pending: Vec::new(),
        }
    }

    fn count(&mut self, graph: &InvocationGraph, start: FunctionId) -> usize {
        if let Some(count) = self.counts[start.index()] {
            return count;
        }
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.visited.fill(0);
            self.generation = 1;
        }
        self.visited[start.index()] = self.generation;
        self.pending.push(start);
        let mut count = 0;
        while let Some(function) = self.pending.pop() {
            count += usize::from(self.candidates[function.index()]);
            for &invocation in graph.incoming_contract_visible_invocations(function) {
                self.visit(graph.caller(invocation));
            }
            for &edge in graph.transparent_parents(function) {
                self.visit(graph.transparent_parent(edge));
            }
        }
        self.counts[start.index()] = Some(count);
        count
    }

    fn visit(&mut self, function: FunctionId) {
        let stamp = &mut self.visited[function.index()];
        if *stamp != self.generation {
            *stamp = self.generation;
            self.pending.push(function);
        }
    }
}

fn provenance(state: &State) -> &crate::effects::provenance::EffectProvenance {
    match state {
        TrackedState::Concrete(state) => state.provenance(),
        TrackedState::Obligation(state) => state.provenance(),
    }
}
