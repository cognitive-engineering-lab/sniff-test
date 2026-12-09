//! Concrete and documentation-obligation propagation over the invocation graph.
//!
//! A forward walk from the report roots ([`RootRoutes`]) bounds the search.
//! One worklist follows concrete operations and documented invocations back to
//! callers. Each documented invocation starts in its caller's defining crate.

mod effect;
mod graph;
mod model;
mod routes;
mod worklist;

pub use effect::{EffectSeed, Propagation, TrackedTermination};
pub use graph::{FunctionId, InvocationId, UnknownBoundary, UnknownBoundaryKind};
pub use model::{
    EffectTrace, HandledTrace, TerminationSite, TraceNode, TraceNodeId, TraceParent, UnknownTrace,
};
pub use routes::{EdgeScope, RootRoutes};
pub use worklist::{PathTracking, TraceMode, trace_effect, trace_effect_with};

pub(crate) use model::{PropagatedSite, PropagationSites};
