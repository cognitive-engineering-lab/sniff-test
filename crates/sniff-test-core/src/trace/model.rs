use crate::effects::obligation::{TrackedOrigin, TrackedState, TrackedTermination};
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
    pub call: Option<crate::artifact::CallId>,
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
pub struct TraceNode {
    pub(crate) origin: TrackedOrigin,
    pub(crate) function: FunctionId,
    pub(crate) state: TrackedState,
    pub(crate) root: usize,
    pub(crate) sites: PropagationSites,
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
    pub const fn state(&self) -> &TrackedState {
        &self.state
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
    pub(crate) state: TrackedState,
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
    pub const fn state(&self) -> &TrackedState {
        &self.state
    }

    #[must_use]
    pub const fn boundary(&self) -> &UnknownBoundary {
        &self.boundary
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceOutcome {
    Handled(TrackedOrigin),
    Escaped(TrackedOrigin),
    Unknown {
        origin: TrackedOrigin,
        boundary: UnknownBoundary,
    },
}

#[derive(Clone, Debug, Default)]
pub struct EffectTrace {
    pub(crate) nodes: Vec<TraceNode>,
    /// Invocations where at least one marker consumed an obligation.
    pub(crate) obligation_invocations:
        Vec<(TraceNodeId, InvocationId, Option<crate::artifact::CallId>)>,
    pub(crate) handled: Vec<HandledTrace>,
    pub(crate) escaped: Vec<(TrackedOrigin, TraceNodeId)>,
    pub(crate) unknown: Vec<UnknownTrace>,
    pub(crate) outcomes: Vec<TraceOutcome>,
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

    #[must_use]
    pub fn outcomes(&self) -> impl ExactSizeIterator<Item = TraceOutcome> + '_ {
        self.outcomes.iter().cloned()
    }
}
