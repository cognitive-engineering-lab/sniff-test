use rustc_data_structures::fx::FxHashMap;

use crate::trace::{FunctionId, PropagationEdge, UnknownBoundary};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceNodeId(pub(crate) usize);

impl TraceNodeId {
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceEdgeId(pub(crate) usize);

impl TraceEdgeId {
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceNode<O, S> {
    pub(crate) origin: O,
    pub(crate) function: FunctionId,
    pub(crate) state: S,
    pub(crate) depth: usize,
    pub(crate) predecessor: Option<TraceEdgeId>,
}

impl<O, S> TraceNode<O, S> {
    #[must_use]
    pub const fn origin(&self) -> &O {
        &self.origin
    }

    #[must_use]
    pub const fn function(&self) -> FunctionId {
        self.function
    }

    #[must_use]
    pub const fn state(&self) -> &S {
        &self.state
    }

    #[must_use]
    pub const fn depth(&self) -> usize {
        self.depth
    }

    #[must_use]
    pub const fn predecessor(&self) -> Option<TraceEdgeId> {
        self.predecessor
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceEdge {
    pub(crate) from: TraceNodeId,
    pub(crate) to: TraceNodeId,
    pub(crate) propagation: PropagationEdge,
}

impl TraceEdge {
    #[must_use]
    pub const fn from(self) -> TraceNodeId {
        self.from
    }

    #[must_use]
    pub const fn to(self) -> TraceNodeId {
        self.to
    }

    #[must_use]
    pub const fn propagation(self) -> PropagationEdge {
        self.propagation
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminationSite<O> {
    Source(O),
    Function(FunctionId),
    Invocation(crate::trace::InvocationId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandledTrace<O, T> {
    pub(crate) origin: O,
    pub(crate) node: Option<TraceNodeId>,
    pub(crate) site: TerminationSite<O>,
    pub(crate) termination: T,
}

impl<O, T> HandledTrace<O, T> {
    #[must_use]
    pub const fn origin(&self) -> &O {
        &self.origin
    }

    #[must_use]
    pub const fn node(&self) -> Option<TraceNodeId> {
        self.node
    }

    #[must_use]
    pub const fn site(&self) -> &TerminationSite<O> {
        &self.site
    }

    #[must_use]
    pub const fn termination(&self) -> &T {
        &self.termination
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownTrace<O, S> {
    pub(crate) origin: O,
    pub(crate) node: Option<TraceNodeId>,
    pub(crate) function: FunctionId,
    pub(crate) state: S,
    pub(crate) boundary: UnknownBoundary,
}

impl<O, S> UnknownTrace<O, S> {
    #[must_use]
    pub const fn origin(&self) -> &O {
        &self.origin
    }

    #[must_use]
    pub const fn node(&self) -> Option<TraceNodeId> {
        self.node
    }

    #[must_use]
    pub const fn function(&self) -> FunctionId {
        self.function
    }

    #[must_use]
    pub const fn state(&self) -> &S {
        &self.state
    }

    #[must_use]
    pub const fn boundary(&self) -> &UnknownBoundary {
        &self.boundary
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceOutcome<O> {
    Handled(O),
    Escaped(O),
    Unknown {
        origin: O,
        boundary: UnknownBoundary,
    },
}

#[derive(Clone, Debug)]
pub struct EffectTrace<O, S, T> {
    /// Source hop of each path composed entirely of visible calls in one crate.
    /// Such paths need just their outer call and source call for compact diagnostics.
    pub(crate) compact_sources: Option<Vec<Option<TraceNodeId>>>,
    pub(crate) nodes: Vec<TraceNode<O, S>>,
    pub(crate) edges: Vec<TraceEdge>,
    /// Additional invocation edges parallel to a node's primary predecessor.
    pub(crate) siblings: FxHashMap<TraceNodeId, Vec<TraceEdgeId>>,
    pub(crate) handled: Vec<HandledTrace<O, T>>,
    pub(crate) escaped: Vec<(O, TraceNodeId)>,
    pub(crate) unknown: Vec<UnknownTrace<O, S>>,
    pub(crate) outcomes: Vec<TraceOutcome<O>>,
}

impl<O, S, T> Default for EffectTrace<O, S, T> {
    fn default() -> Self {
        Self {
            compact_sources: None,
            nodes: Vec::new(),
            edges: Vec::new(),
            siblings: FxHashMap::default(),
            handled: Vec::new(),
            escaped: Vec::new(),
            unknown: Vec::new(),
            outcomes: Vec::new(),
        }
    }
}

impl<O, S, T> EffectTrace<O, S, T> {
    #[must_use]
    pub fn node(&self, id: TraceNodeId) -> Option<&TraceNode<O, S>> {
        self.nodes.get(id.index())
    }

    #[must_use]
    pub fn edge(&self, id: TraceEdgeId) -> Option<&TraceEdge> {
        self.edges.get(id.index())
    }

    /// All incoming edges for a node share the same predecessor node.
    pub fn incoming_edges(&self, node: TraceNodeId) -> impl Iterator<Item = TraceEdge> + '_ {
        let first = self.node(node).and_then(TraceNode::predecessor);
        first
            .into_iter()
            .chain(self.siblings.get(&node).into_iter().flatten().copied())
            .map(|id| self.edges[id.index()])
    }

    /// The first invocation crossed when propagating outward from this contract.
    pub(crate) fn source_hop(&self, node: TraceNodeId) -> Option<TraceEdge> {
        self.predecessors(node)
            .filter(|edge| matches!(edge.propagation(), PropagationEdge::Invocation(_)))
            .last()
    }

    /// Walk from the reporting node toward its seed, stopping at a contract handoff.
    pub fn predecessors(&self, mut node: TraceNodeId) -> impl Iterator<Item = TraceEdge> + '_ {
        let mut seen = std::collections::BTreeSet::new();
        std::iter::from_fn(move || {
            if !seen.insert(node) {
                return None;
            }
            let edge = *self.edge(self.node(node)?.predecessor()?)?;
            if edge.propagation == PropagationEdge::Handoff {
                return None;
            }
            node = edge.from;
            Some(edge)
        })
    }
}

impl<O: Clone, S, T> EffectTrace<O, S, T> {
    #[must_use]
    pub fn nodes(&self) -> impl ExactSizeIterator<Item = &TraceNode<O, S>> {
        self.nodes.iter()
    }

    #[must_use]
    pub fn edges(&self) -> impl ExactSizeIterator<Item = TraceEdge> + '_ {
        self.edges.iter().copied()
    }

    #[must_use]
    pub fn handled(&self) -> impl ExactSizeIterator<Item = &HandledTrace<O, T>> {
        self.handled.iter()
    }

    #[must_use]
    pub fn escaped(&self) -> impl ExactSizeIterator<Item = (&O, TraceNodeId)> {
        self.escaped.iter().map(|(origin, node)| (origin, *node))
    }

    #[must_use]
    pub fn unknown(&self) -> impl ExactSizeIterator<Item = &UnknownTrace<O, S>> {
        self.unknown.iter()
    }

    #[must_use]
    pub fn outcomes(&self) -> impl ExactSizeIterator<Item = TraceOutcome<O>> + '_ {
        self.outcomes.iter().cloned()
    }
}
