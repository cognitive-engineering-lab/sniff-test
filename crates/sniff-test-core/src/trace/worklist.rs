//! Direct, path-specific propagation over the root-reachable invocation graph.
//!
//! Tracing runs in two passes. The concrete pass walks compiler-discovered
//! sources backward along body edges until each is handled, escapes, or
//! reaches a function with a documented contract, where it hands off to that
//! contract. The documentation pass then walks contract obligations backward
//! along signature edges. Handed-off and independently documented contracts
//! are seeded through the same entry point, [`Tracer::seed_documentation`].

use std::collections::{BTreeSet, HashSet, VecDeque};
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

use super::routes::{EdgeScope, RootRoutes};
use super::{
    EffectTrace, FunctionId, HandledTrace, InvocationId, Propagation, PropagationEdge,
    TerminationSite, TraceEdge, TraceEdgeId, TraceNode, TraceNodeId, TraceOutcome, TraceSite,
    UnknownBoundary, UnknownBoundaryKind, UnknownTrace,
};

pub type DomainTrace = EffectTrace<
    TrackedOrigin<ConcreteSource>,
    TrackedState<ConcreteEffectState>,
    TrackedTermination<ConcreteTermination>,
>;

type Origin = TrackedOrigin<ConcreteSource>;
type State = TrackedState<ConcreteEffectState>;
type Termination = TrackedTermination<ConcreteTermination>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceOptions {
    pub max_depth: usize,
    pub state_budget: usize,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            max_depth: 256,
            state_budget: 10_000,
        }
    }
}

/// Trace one effect along the routes discovered from the report roots.
#[must_use]
pub fn trace_effect(
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, ConcreteEffect<'_>>,
    effect: &EffectKey,
    options: TraceOptions,
    routes: &RootRoutes<'_>,
) -> DomainTrace {
    trace_with_projection(graph, tracked, effect, options, routes, None)
}

pub(crate) fn trace_with_projection(
    graph: &InvocationGraph,
    tracked: &TrackedEffect<'_, '_, ConcreteEffect<'_>>,
    effect: &EffectKey,
    options: TraceOptions,
    routes: &RootRoutes<'_>,
    can_contain: Option<&super::ContainmentCheck<'_>>,
) -> DomainTrace {
    let measure = std::env::var_os("SNIFF_PROPAGATION_STATS").is_some();
    let start = measure.then(std::time::Instant::now);
    let mut tracer = Tracer {
        expanded: 0,
        can_contain,
        actionable_parents: FxHashMap::default(),
        graph,
        tracked,
        effect,
        options,
        routes,
        trace: DomainTrace {
            compact_sources: can_contain.map(|_| Vec::new()),
            ..DomainTrace::default()
        },
        compact_seen: FxHashMap::default(),
        budget_safe: FxHashMap::default(),
        root_calls: FxHashMap::default(),
        node_lineage: Vec::new(),
        budgets: Vec::new(),
        concrete_queue: VecDeque::new(),
        documentation_queue: VecDeque::new(),
        seen: HashSet::new(),
        documentation_seen: HashSet::new(),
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
    /// Diagnostic witness for the handoff. Obligation witnesses also carry
    /// their provenance, depth, and budget into the next contract.
    handoff_from: Option<TraceNodeId>,
}

type Position = (Origin, FunctionId, usize, State, usize);

struct SeedBudget {
    origin: FunctionId,
    used: usize,
}

struct NodeLineage {
    root: usize,
    seed: usize,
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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Arrival {
    seed: usize,
    root: usize,
    function: FunctionId,
    source: TraceNodeId,
    state: *const ObligationState,
    depth: usize,
}

struct Tracer<'t, 'e, 'a, 'c> {
    expanded: usize,
    compact_seen: FxHashMap<Arrival, TraceNodeId>,
    can_contain: Option<&'t super::ContainmentCheck<'t>>,
    actionable_parents: FxHashMap<(FunctionId, usize), bool>,
    budget_safe: FxHashMap<FunctionId, bool>,
    root_calls: FxHashMap<Position, FxHashSet<PropagationEdge>>,
    graph: &'t InvocationGraph,
    tracked: &'t TrackedEffect<'e, 'a, ConcreteEffect<'c>>,
    effect: &'t EffectKey,
    options: TraceOptions,
    routes: &'t RootRoutes<'t>,
    trace: DomainTrace,
    /// Report root and original source budget for each trace node.
    node_lineage: Vec<NodeLineage>,
    /// Accepted node count for each independently started seed.
    budgets: Vec<SeedBudget>,
    concrete_queue: VecDeque<TraceNodeId>,
    documentation_queue: VecDeque<TraceNodeId>,
    seen: HashSet<Position>,
    documentation_seen: HashSet<(ContractId, FunctionId, usize, Arc<ObligationState>)>,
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
                let budget = self.new_budget(seed.owner);
                for root in routes.roots_for(seed.owner, EdgeScope::Body) {
                    if let Some(node) = self.add_node(
                        origin,
                        (seed.owner, root),
                        TrackedState::Concrete(seed.state.clone()),
                        0,
                        None,
                        true,
                        Some(budget),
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
            let node = &self.trace.nodes[parent.index()];
            node.state()
                .obligation()
                .map(|state| (state.provenance().clone(), node.depth()))
        });
        let starts_contract = inherited.is_none();
        let routes = self.routes;
        let inherited_root = handoff_from.map(|node| self.node_lineage[node.index()].root);
        let mut roots = routes
            .roots_for(function, EdgeScope::Signature)
            .filter(|root| inherited_root.is_none_or(|inherited| inherited == *root))
            .peekable();
        if starts_contract {
            while roots
                .peek()
                .is_some_and(|root| self.reached.contains(&(contract, function, *root)))
            {
                roots.next();
            }
        }
        if roots.peek().is_none() {
            return;
        }
        let (provenance, depth) =
            inherited.map_or((None, 0), |(state, depth)| (Some(state), depth));
        let predecessor = handoff_from.map(|parent| (parent, PropagationEdge::Handoff));
        let Some(seed) = self
            .tracked
            .obligations()
            .seed_at(contract, function, provenance)
        else {
            return;
        };
        let state = self.obligations.intern(seed.state);
        let budget = starts_contract.then(|| self.new_budget(function));
        for root in roots {
            if starts_contract && self.reached.contains(&(contract, function, root)) {
                continue;
            }
            let key = (contract, function, root, Arc::clone(&state));
            if self.documentation_seen.contains(&key) {
                self.reached.insert((contract, function, root));
                continue;
            }
            if let Some(node) = self.add_node(
                TrackedOrigin::Contract(contract),
                (function, root),
                TrackedState::Obligation(Arc::clone(&state)),
                depth,
                predecessor,
                false,
                budget,
            ) {
                self.documentation_seen.insert(key);
                self.reached.insert((contract, function, root));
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
        let (origin, function, depth) = (*current.origin(), current.function(), current.depth());
        let scope = match current.state() {
            TrackedState::Concrete(_) => EdgeScope::Body,
            TrackedState::Obligation(_) => EdgeScope::Signature,
        };
        let root = self.node_lineage[node.index()].root;
        if routes.is_root(function, root) {
            self.escaped(origin, node);
            return;
        }
        let mut parents = routes.parents_for(function, scope, root).peekable();
        if parents.peek().is_none() {
            self.escaped(origin, node);
            return;
        }
        let mut siblings = FxHashMap::default();
        for (edge, parent) in parents {
            self.expanded += 1;
            if depth >= self.options.max_depth {
                self.unknown_at(origin, node, UnknownBoundaryKind::TraceDepth);
                continue;
            }
            match self.propagate(node, edge) {
                Propagation::Follow(next) => {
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
                    // Interned states include provenance and all remaining requirements.
                    // The local map fixes the predecessor, root, depth, and seed budget.
                    let group = match (&next, edge) {
                        (TrackedState::Obligation(state), PropagationEdge::Invocation(_)) => {
                            Some((parent, Arc::as_ptr(state)))
                        }
                        _ => None,
                    };
                    if let Some(child) = group.and_then(|key| siblings.get(&key).copied()) {
                        let id = TraceEdgeId(self.trace.edges.len());
                        self.trace.edges.push(TraceEdge {
                            from: node,
                            to: child,
                            propagation: edge,
                        });
                        self.trace.siblings.entry(child).or_default().push(id);
                        if let Some(sources) = &mut self.trace.compact_sources
                            && let PropagationEdge::Invocation(invocation) = edge
                            && self
                                .graph
                                .source_edge(invocation, function)
                                .is_none_or(|call| {
                                    call.source_range.is_none() || !call.macro_expansions.is_empty()
                                })
                        {
                            sources[child.index()] = None;
                        }
                        continue;
                    }
                    // Concrete paths entering a contract stay distinct, since
                    // each one hands off with its own effect provenance.
                    let dedup = matches!(next, TrackedState::Concrete(_))
                        && self
                            .tracked
                            .obligations()
                            .boundary_contract(parent, self.effect)
                            .is_none();
                    if let Some(child) = self.add_node(
                        origin,
                        (parent, root),
                        next,
                        depth + 1,
                        Some((node, edge)),
                        dedup,
                        None,
                    ) {
                        if let Some(key) = group {
                            siblings.insert(key, child);
                        }
                        match self.trace.nodes[child.index()].state() {
                            TrackedState::Concrete(_) => self.concrete_queue.push_back(child),
                            TrackedState::Obligation(_) => {
                                self.documentation_queue.push_back(child);
                            }
                        }
                    }
                }
                Propagation::Ignore => {}
                Propagation::Unknown(boundary) => {
                    self.unknown_boundary(origin, node, boundary);
                }
            }
        }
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

    fn new_budget(&mut self, function: FunctionId) -> usize {
        let seed = self.budgets.len();
        self.budgets.push(SeedBudget {
            origin: function,
            used: 0,
        });
        seed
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

    fn plain_source(
        &self,
        function: FunctionId,
        predecessor: Option<(TraceNodeId, PropagationEdge)>,
    ) -> Option<TraceNodeId> {
        let (parent, PropagationEdge::Invocation(invocation)) = predecessor? else {
            return None;
        };
        let from = &self.trace.nodes[parent.index()];
        let target = from.function();
        let call = self.graph.source_edge(invocation, target)?;
        if !call.macro_expansions.is_empty()
            || call.source_range.is_none()
            || self
                .graph
                .stable_function(target)
                .def_path_hash
                .stable_crate_id()
                != self
                    .graph
                    .stable_function(function)
                    .def_path_hash
                    .stable_crate_id()
        {
            return None;
        }
        if let Some(source) = self.trace.compact_sources.as_ref()?[parent.index()] {
            return Some(source);
        }
        let at_seed = from
            .predecessor()
            .is_none_or(|id| self.trace.edges[id.index()].propagation == PropagationEdge::Handoff);
        at_seed.then_some(TraceNodeId(self.trace.nodes.len()))
    }

    fn merge_arrival(
        &mut self,
        arrival: Arrival,
        parent: TraceNodeId,
        propagation: PropagationEdge,
    ) -> bool {
        let Some(&existing) = self.compact_seen.get(&arrival) else {
            self.compact_seen
                .insert(arrival, TraceNodeId(self.trace.nodes.len()));
            return false;
        };
        let start = self.budgets[arrival.seed].origin;
        if !*self.budget_safe.entry(start).or_insert_with(|| {
            self.routes
                .within_seed_budget(start, self.options.state_budget)
        }) {
            return false;
        }
        // A later actionable call must supersede the incoming branch as the
        // containment site, including when the report root is a closure.
        let actionable = self
            .actionable_parents
            .entry((arrival.function, arrival.root))
            .or_insert_with(|| {
                self.routes
                    .parents_for(arrival.function, EdgeScope::Signature, arrival.root)
                    .all(|(edge, caller)| {
                        let PropagationEdge::Invocation(invocation) = edge else {
                            return false;
                        };
                        self.graph
                            .source_edge(invocation, arrival.function)
                            .is_some_and(|call| {
                                self.can_contain.is_some_and(|check| {
                                    check(self.graph.stable_function(caller), call.id)
                                })
                            })
                    })
            });
        if !*actionable {
            return false;
        }
        // Marker attribution still visits the incoming transition.
        self.trace.edges.push(TraceEdge {
            from: parent,
            to: existing,
            propagation,
        });
        true
    }

    /// Appends a node unless it would repeat an ancestor, or, with `dedup`,
    /// repeat an already explored position.
    #[allow(
        clippy::too_many_arguments,
        reason = "context branches and handoffs preserve the diagnostic predecessor and originating seed budget"
    )]
    fn add_node(
        &mut self,
        origin: Origin,
        (function, root): (FunctionId, usize),
        state: State,
        depth: usize,
        predecessor: Option<(TraceNodeId, PropagationEdge)>,
        dedup: bool,
        seed_override: Option<usize>,
    ) -> Option<TraceNodeId> {
        if let Some((parent, propagation)) = predecessor
            && propagation != PropagationEdge::Handoff
            && self.same_ancestor(parent, origin, function, &state)
        {
            self.unknown_at(origin, parent, UnknownBoundaryKind::Cycle);
            return None;
        }
        let mut extra_root_call = false;
        let mut first_root_call = None;
        if dedup {
            let position = (origin, function, root, state.clone(), depth);
            let root_call = predecessor.and_then(|(_, edge)| {
                (self.routes.is_root(function, root)
                    && matches!(edge, PropagationEdge::Invocation(_)))
                .then_some(edge)
            });
            if let Some(call) = root_call {
                if let Some(calls) = self.root_calls.get_mut(&position) {
                    if !calls.insert(call) {
                        return None;
                    }
                    // The state was already charged. The new edge identifies
                    // another terminal warning at a different root call site.
                    extra_root_call = true;
                } else if self.seen.insert(position.clone()) {
                    first_root_call = Some((position, call));
                } else {
                    return None;
                }
            } else if !self.seen.insert(position) {
                return None;
            }
        }
        let seed = if let Some(seed) = seed_override {
            seed
        } else if let Some((parent, _)) = predecessor {
            self.node_lineage[parent.index()].seed
        } else {
            self.new_budget(function)
        };
        let plain = self
            .trace
            .compact_sources
            .as_ref()
            .and_then(|_| self.plain_source(function, predecessor));
        if let (Some(source), Some((parent, propagation)), TrackedState::Obligation(obligation)) =
            (plain, predecessor, &state)
            && source.index() < self.trace.nodes.len()
            && !self.routes.is_report_root(function)
            && self.budgets[seed].used < self.options.state_budget
        {
            let arrival = Arrival {
                seed,
                root,
                function,
                source,
                state: Arc::as_ptr(obligation),
                depth,
            };
            if self.merge_arrival(arrival, parent, propagation) {
                return None;
            }
        }
        if !extra_root_call && self.budgets[seed].used >= self.options.state_budget {
            let kind = UnknownBoundaryKind::TraceStateBudget;
            match predecessor {
                Some((parent, _)) => self.unknown_at(origin, parent, kind),
                None => self.detached_unknown(origin, function, state, kind),
            }
            return None;
        }
        let id = TraceNodeId(self.trace.nodes.len());
        if let Some(sources) = &mut self.trace.compact_sources {
            sources.push(plain);
        }
        if !extra_root_call {
            self.budgets[seed].used += 1;
        }
        if let Some((position, call)) = first_root_call {
            self.root_calls.entry(position).or_default().insert(call);
        }
        self.node_lineage.push(NodeLineage { root, seed });
        self.trace.nodes.push(TraceNode {
            origin,
            function,
            state,
            depth,
            predecessor: None,
        });
        if let Some((from, propagation)) = predecessor {
            let edge_id = TraceEdgeId(self.trace.edges.len());
            self.trace.edges.push(TraceEdge {
                from,
                to: id,
                propagation,
            });
            self.trace.nodes[id.index()].predecessor = Some(edge_id);
        }
        Some(id)
    }

    fn same_ancestor(
        &self,
        mut node: TraceNodeId,
        origin: Origin,
        function: FunctionId,
        state: &State,
    ) -> bool {
        // A path cannot return to a component after leaving it.
        let component = self.routes.component(function);
        loop {
            let ancestor = &self.trace.nodes[node.index()];
            if self.routes.component(ancestor.function()) != component {
                return false;
            }
            if ancestor.function() == function
                && *ancestor.origin() == origin
                && ancestor.state() == state
            {
                return true;
            }
            let Some(edge) = ancestor.predecessor() else {
                return false;
            };
            let edge = &self.trace.edges[edge.index()];
            if edge.propagation == PropagationEdge::Handoff {
                return false;
            }
            node = edge.from;
        }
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

    fn unknown_at(&mut self, origin: Origin, node: TraceNodeId, kind: UnknownBoundaryKind) {
        self.unknown_boundary(origin, node, UnknownBoundary::new(kind));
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

    fn detached_unknown(
        &mut self,
        origin: Origin,
        function: FunctionId,
        state: State,
        kind: UnknownBoundaryKind,
    ) {
        let boundary = UnknownBoundary::new(kind);
        self.trace.unknown.push(UnknownTrace {
            origin,
            node: None,
            function,
            state,
            boundary: boundary.clone(),
        });
        self.trace
            .outcomes
            .push(TraceOutcome::Unknown { origin, boundary });
    }
}

/// Scratch storage and owner counts for one effect's independent-seed ordering.
/// Candidate membership is fixed for the entire sort, including unreachable
/// seeds. Changing that set or tie order can change trace-budget outcomes.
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
