use crate::trace::{FunctionId, InvocationId, PropagationEdge, UnknownBoundary};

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
    pub edge: PropagationEdge,
    pub target: FunctionId,
}

/// Finite site identity carried alongside the semantic state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct PropagationSites {
    pub anchor: Option<PropagatedSite>,
    pub containment: Option<PropagatedSite>,
    pub source: Option<PropagatedSite>,
    pub diagnostic_source: Option<PropagatedSite>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceNode<O, S> {
    pub(crate) origin: O,
    pub(crate) function: FunctionId,
    pub(crate) state: S,
    pub(crate) root: usize,
    pub(crate) sites: PropagationSites,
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
    pub(crate) nodes: Vec<TraceNode<O, S>>,
    /// Invocations where at least one marker consumed an obligation.
    pub(crate) obligation_invocations: Vec<(TraceNodeId, InvocationId)>,
    pub(crate) handled: Vec<HandledTrace<O, T>>,
    pub(crate) escaped: Vec<(O, TraceNodeId)>,
    pub(crate) unknown: Vec<UnknownTrace<O, S>>,
    pub(crate) outcomes: Vec<TraceOutcome<O>>,
}

impl<O, S, T> Default for EffectTrace<O, S, T> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            obligation_invocations: Vec::new(),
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
}

impl<O: Clone, S, T> EffectTrace<O, S, T> {
    #[must_use]
    pub fn nodes(&self) -> impl ExactSizeIterator<Item = &TraceNode<O, S>> {
        self.nodes.iter()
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
