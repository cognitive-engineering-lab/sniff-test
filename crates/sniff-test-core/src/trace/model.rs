use rustc_data_structures::fx::FxHashMap;

use crate::effects::obligation::{
    ObligationMarkerUse, TrackedOrigin, TrackedState, TrackedTermination,
};
use crate::trace::{FunctionId, InvocationId, UnknownBoundary};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TraceNodeId(pub(crate) usize);

impl TraceNodeId {
    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// A graph edge with its precise target branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PropagatedSite {
    pub edge: InvocationId,
    pub target: FunctionId,
}

/// Finite site identity carried alongside the semantic state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct PropagationSites {
    /// Most recent call crossed toward the report root.
    pub sink: Option<PropagatedSite>,
    pub justification: Option<crate::effects::concrete::ConcreteSource>,
    pub source: Option<PropagatedSite>,
}

/// The node and call this node was reached from, one hop closer to the origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TraceParent {
    pub node: TraceNodeId,
    pub edge: InvocationId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceNode {
    pub(crate) origin: TrackedOrigin,
    pub(crate) function: FunctionId,
    pub(crate) state: std::sync::Arc<TrackedState>,
    pub(crate) sites: PropagationSites,
    /// `None` for the node that seeds an origin.
    pub(crate) parent: Option<TraceParent>,
}

impl TraceNode {
    #[must_use]
    pub const fn origin(&self) -> &TrackedOrigin {
        &self.origin
    }

    #[must_use]
    pub const fn function(&self) -> FunctionId {
        self.function
    }

    #[must_use]
    pub fn state(&self) -> &TrackedState {
        &self.state
    }

    #[must_use]
    pub const fn parent(&self) -> Option<TraceParent> {
        self.parent
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminationSite {
    Source(TrackedOrigin),
    Function(FunctionId),
    Invocation {
        invocation: InvocationId,
        call: Option<crate::artifact::CallId>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandledTrace {
    pub(crate) origin: TrackedOrigin,
    pub(crate) node: Option<TraceNodeId>,
    pub(crate) site: TerminationSite,
    pub(crate) termination: TrackedTermination,
}

impl HandledTrace {
    #[must_use]
    pub const fn origin(&self) -> &TrackedOrigin {
        &self.origin
    }

    #[must_use]
    pub const fn node(&self) -> Option<TraceNodeId> {
        self.node
    }

    #[must_use]
    pub const fn site(&self) -> &TerminationSite {
        &self.site
    }

    #[must_use]
    pub const fn termination(&self) -> &TrackedTermination {
        &self.termination
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownTrace {
    pub(crate) origin: TrackedOrigin,
    pub(crate) node: Option<TraceNodeId>,
    pub(crate) function: FunctionId,
    pub(crate) state: std::sync::Arc<TrackedState>,
    pub(crate) boundary: UnknownBoundary,
}

impl UnknownTrace {
    #[must_use]
    pub const fn origin(&self) -> &TrackedOrigin {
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
    pub fn state(&self) -> &TrackedState {
        &self.state
    }

    #[must_use]
    pub const fn boundary(&self) -> &UnknownBoundary {
        &self.boundary
    }
}

#[derive(Clone, Debug, Default)]
pub struct EffectTrace {
    pub(crate) expanded_hops: usize,
    pub(crate) nodes: Vec<TraceNode>,
    pub(crate) obligation_markers: Vec<ObligationMarkerUse>,
    pub(crate) handled: Vec<HandledTrace>,
    pub(crate) escaped: Vec<(TrackedOrigin, TraceNodeId)>,
    pub(crate) unknown: Vec<UnknownTrace>,
    /// Arrivals at a node's position after the first. With each node's own
    /// parent they form every way the position is reached.
    pub(crate) merged_arrivals: FxHashMap<TraceNodeId, Vec<TraceParent>>,
}

impl EffectTrace {
    #[must_use]
    pub fn node(&self, id: TraceNodeId) -> Option<&TraceNode> {
        self.nodes.get(id.index())
    }

    #[must_use]
    pub fn nodes(&self) -> impl ExactSizeIterator<Item = &TraceNode> {
        self.nodes.iter()
    }

    /// The first arrival at `node`'s position, then the merged ones.
    pub(crate) fn arrivals(&self, node: TraceNodeId) -> impl Iterator<Item = TraceParent> + '_ {
        self.nodes[node.index()].parent.into_iter().chain(
            self.merged_arrivals
                .get(&node)
                .into_iter()
                .flatten()
                .copied(),
        )
    }

    #[must_use]
    pub fn handled(&self) -> impl ExactSizeIterator<Item = &HandledTrace> {
        self.handled.iter()
    }

    #[must_use]
    pub fn escaped(&self) -> impl ExactSizeIterator<Item = (&TrackedOrigin, TraceNodeId)> {
        self.escaped.iter().map(|(origin, node)| (origin, *node))
    }

    #[must_use]
    pub fn unknown(&self) -> impl ExactSizeIterator<Item = &UnknownTrace> {
        self.unknown.iter()
    }
}
