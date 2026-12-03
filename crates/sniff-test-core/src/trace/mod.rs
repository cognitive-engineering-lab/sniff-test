//! Concrete and documentation-obligation propagation over the invocation graph.
//!
//! A forward walk from the report roots ([`RootRoutes`]) bounds the search.
//! Tracing then runs a concrete pass and a documentation pass over those
//! routes. Concrete handoffs start with the contract's provenance.
//! Handoffs within the documentation pass retain the incoming provenance.

mod effect;
mod graph;
mod model;
mod routes;
mod worklist;

pub use effect::{EffectSeed, Propagation, PropagationEdge, TraceSite};
pub use graph::{
    FunctionId, InvocationId, TransparentBodyEdgeId, UnknownBoundary, UnknownBoundaryKind,
};
pub use model::{
    EffectTrace, HandledTrace, TerminationSite, TraceNode, TraceNodeId, TraceOutcome, UnknownTrace,
};
pub use routes::{EdgeScope, RootRoutes};
pub use worklist::{DomainTrace, trace_effect};

pub(crate) use model::{PropagatedSite, PropagationSites};
pub(crate) use routes::SiteRoutes;

/// Whether a real source call can carry a workspace justification.
pub type ContainmentCheck<'a> =
    dyn Fn(crate::artifact::FunctionId, crate::artifact::CallId) -> bool + 'a;
